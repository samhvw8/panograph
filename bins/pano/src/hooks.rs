//! Universal `<5 ms` daemonless 6-harness prompt hook (`pano hook`).
//!
//! Architecture & safety invariants:
//! - Strictly synchronous, zero `tokio`, zero daemon IPC, zero `git` subprocess spawns.
//! - Failure-safe: `PANO_NO_HOOK=1`, `agy` with `invocationNum > 0`, unindexed repo, busy lock,
//!   malformed/empty stdin JSON, exceeded `--deadline-ms`, or empty symbol hits ALWAYS exit `0`
//!   cleanly with empty stdout.
//! - Probes `mmap` `graph.cg` (`CgSnapshot::open_fast`) BEFORE touching SQLite so zero-hit
//!   prompts return in `<1 ms`, and on hits queries ONLY the ~15 matched + 1-hop `NodeId`s
//!   from `panograph.db` in O(1) time (never scanning the full repository).
//! - Caps total emitted output strictly to `<= 1536` bytes (`<= 1.5 KB`), wrapping in `agy`
//!   protojson `injectSteps` when `--harness agy` and Claude `hookSpecificOutput` when
//!   `--harness claude`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::env;
use std::fmt::Write as _;
use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use pano_core::{
    EdgeKind, NodeId, NodeKind, TELEMETRY_SCHEMA_VERSION, TelemetryEvent, repo_telemetry_tag,
    scrub_telemetry_query,
};
use pano_storage::cg_format::NODE_FLAG_TEST;
use pano_storage::manifest::CURRENT_MANIFEST_FILE;
use pano_storage::{
    CgSnapshot, CurrentManifest, DeltaGraph, PanoDb, RoOpenOptions, is_telemetry_enabled,
    now_unix_secs, open_db_ro, record_event_direct,
};
use serde_json::{Value, json};

use crate::cli::{Cli, HookArgs, HookHarness, HookSubcommand};
use crate::telemetry_cmd::load_telemetry_config_fast;

const MAX_STDIN_BYTES: u64 = 64 * 1024;
const MAX_OUTPUT_BYTES: usize = 1536;
const MAX_WALK_UP_DEPTH: usize = 32;

const STOP_WORDS: &[&str] = &[
    "the", "and", "for", "with", "that", "this", "from", "into", "what", "when", "where", "which",
    "how", "why", "does", "make", "need", "want", "please", "help", "show", "find", "check",
    "update", "change", "add", "fix", "bug", "code", "file", "files", "function", "method",
    "class", "struct", "type", "test", "tests", "run", "build", "error", "warning", "line",
    "lines", "about", "after", "before", "should", "could", "would", "have", "been", "being",
    "are", "was", "were", "not", "but", "all", "can", "use", "using", "only", "also", "just",
    "like", "more", "some", "than", "then", "them", "they", "their", "there", "here", "your",
    "our", "its", "true", "false", "null", "none", "void", "return", "const", "let", "var",
    "pub", "def", "import", "export", "async", "await",
];

pub fn run_hook(cli: &Cli, args: &HookArgs) -> ExitCode {
    let kind = args.kind.unwrap_or(HookSubcommand::Prompt);
    run_hook_dispatch(cli.repo.as_deref(), kind, args.harness, args.deadline_ms)
}

pub fn run_hook_dispatch(
    repo_override: Option<&Path>,
    kind: HookSubcommand,
    harness: HookHarness,
    deadline_ms: u64,
) -> ExitCode {
    match kind {
        HookSubcommand::SessionStart => run_hook_session_start(repo_override, harness),
        HookSubcommand::Prompt => run_hook_direct(repo_override, harness, deadline_ms),
        HookSubcommand::PreTool => run_hook_pre_tool(repo_override, harness),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IndexKind {
    Panograph,
    LegacyCodegraph,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionRepoState {
    Panograph,
    LegacyCodegraph,
    UninitializedCodeRepo,
}

const CODE_REPO_MANIFESTS: &[&str] = &[
    "Cargo.toml",
    "package.json",
    "pyproject.toml",
    "go.mod",
    "pom.xml",
    "composer.json",
    "Gemfile",
    "CMakeLists.txt",
];

fn read_stdin_bounded() -> String {
    if io::stdin().is_terminal() {
        return String::new();
    }
    let mut buf = String::new();
    let mut limited = io::stdin().take(MAX_STDIN_BYTES);
    if limited.read_to_string(&mut buf).is_err() {
        return String::new();
    }
    buf
}

fn home_dir_opt() -> Option<PathBuf> {
    env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn tmpdir_opt() -> Option<PathBuf> {
    env::var_os("TMPDIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn is_excluded_walk_root(
    dir: &Path,
    home: Option<&Path>,
    home_canon: Option<&Path>,
    tmp_env: Option<&Path>,
    tmp_canon: Option<&Path>,
) -> bool {
    if dir == Path::new("/") || dir == Path::new("/tmp") || dir == Path::new("/private/tmp") {
        return true;
    }
    if home == Some(dir) || tmp_env == Some(dir) {
        return true;
    }
    if let Ok(canon) = std::fs::canonicalize(dir) {
        if canon == Path::new("/")
            || canon == Path::new("/tmp")
            || canon == Path::new("/private/tmp")
            || home_canon == Some(canon.as_path())
            || tmp_canon == Some(canon.as_path())
        {
            return true;
        }
    }
    false
}

/// Resolve an indexed root (`local-wins, umbrella-fallback`) while respecting `$HOME`, `/`,
/// `/tmp`, and `$TMPDIR` boundaries so hooks stay silent in home/temp directories.
fn find_any_indexed_repo_root(start: &Path) -> Option<(PathBuf, IndexKind)> {
    let home = home_dir_opt();
    let home_canon = home.as_deref().and_then(|h| std::fs::canonicalize(h).ok());
    let tmp_env = tmpdir_opt();
    let tmp_canon = tmp_env.as_deref().and_then(|t| std::fs::canonicalize(t).ok());
    if is_excluded_walk_root(
        start,
        home.as_deref(),
        home_canon.as_deref(),
        tmp_env.as_deref(),
        tmp_canon.as_deref(),
    ) {
        return None;
    }
    if let Ok(resolved) = pano_workspace::resolve_index_root(start) {
        let idx_root = resolved.index_root();
        if !is_excluded_walk_root(
            idx_root,
            home.as_deref(),
            home_canon.as_deref(),
            tmp_env.as_deref(),
            tmp_canon.as_deref(),
        ) {
            match resolved {
                pano_workspace::ResolvedIndex::Local { repo_root, .. } => {
                    return Some((repo_root, IndexKind::Panograph));
                }
                pano_workspace::ResolvedIndex::WorktreeOverlay {
                    wt_root,
                    base_root,
                    ..
                } => {
                    if wt_root
                        .join(".panograph")
                        .join(pano_storage::manifest::WORKTREE_MANIFEST_FILE)
                        .is_file()
                    {
                        return Some((wt_root, IndexKind::Panograph));
                    }
                    return Some((base_root, IndexKind::Panograph));
                }
                pano_workspace::ResolvedIndex::UmbrellaChild { umbrella_root, .. } => {
                    return Some((umbrella_root, IndexKind::Panograph));
                }
                pano_workspace::ResolvedIndex::LegacyCodegraph { repo_root, .. } => {
                    return Some((repo_root, IndexKind::LegacyCodegraph));
                }
                pano_workspace::ResolvedIndex::Uninitialized { .. } => {}
            }
        }
    }

    // Legacy hook fallback: detect bare `.panograph/` or `.codegraph/` marker directories
    // (without weakening `resolve_index_root` for queries or indexing), stopping before
    // `$HOME`, `/`, `/tmp`, and `$TMPDIR`.
    let mut cur = start.to_path_buf();
    for _ in 0..MAX_WALK_UP_DEPTH {
        if is_excluded_walk_root(
            &cur,
            home.as_deref(),
            home_canon.as_deref(),
            tmp_env.as_deref(),
            tmp_canon.as_deref(),
        ) {
            break;
        }
        if cur.join(".panograph").is_dir() {
            return Some((cur, IndexKind::Panograph));
        }
        if cur.join(".codegraph").is_dir() {
            return Some((cur, IndexKind::LegacyCodegraph));
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

/// `<1 ms` 4-state repo detector for `pano hook session-start`:
/// 1. `.panograph/` indexed
/// 2. legacy `.codegraph/` only (read-only)
/// 3. uninitialized code repository (`.git` or project manifest)
/// 4. non-repo directory (`None` -> silent, zero disk writes)
fn detect_session_repo_state(start: &Path) -> Option<(PathBuf, SessionRepoState)> {
    if let Some((root, kind)) = find_any_indexed_repo_root(start) {
        let state = match kind {
            IndexKind::Panograph => SessionRepoState::Panograph,
            IndexKind::LegacyCodegraph => SessionRepoState::LegacyCodegraph,
        };
        return Some((root, state));
    }

    let home = home_dir_opt();
    let home_canon = home.as_deref().and_then(|h| std::fs::canonicalize(h).ok());
    let tmp_env = tmpdir_opt();
    let tmp_canon = tmp_env.as_deref().and_then(|t| std::fs::canonicalize(t).ok());
    let mut cur = start.to_path_buf();
    for _ in 0..MAX_WALK_UP_DEPTH {
        if is_excluded_walk_root(
            &cur,
            home.as_deref(),
            home_canon.as_deref(),
            tmp_env.as_deref(),
            tmp_canon.as_deref(),
        ) {
            break;
        }
        if cur.join(".git").exists()
            || CODE_REPO_MANIFESTS.iter().any(|m| cur.join(m).is_file())
        {
            return Some((cur, SessionRepoState::UninitializedCodeRepo));
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

fn record_hook_telemetry(
    op: &str,
    harness: HookHarness,
    repo_root: &Path,
    started: Instant,
    hits: Option<usize>,
    bytes: usize,
    query: Option<&str>,
) {
    let cfg = load_telemetry_config_fast();
    if !is_telemetry_enabled(&cfg) {
        return;
    }
    let q = if cfg.record_queries {
        query
            .map(scrub_telemetry_query)
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    let h = env::var("HORDO_HARNESS")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| harness.as_str().to_string());
    let ev = TelemetryEvent {
        ts: now_unix_secs(),
        v: TELEMETRY_SCHEMA_VERSION,
        src: "hook".to_string(),
        op: op.to_string(),
        harness: Some(h),
        repo: Some(repo_telemetry_tag(repo_root)),
        ms: TelemetryEvent::round_ms(started.elapsed().as_secs_f64() * 1000.0),
        fresh: Some("fresh".to_string()),
        hits,
        bytes,
        seen_saved: 0,
        preds: Vec::new(),
        q,
    };
    record_event_direct(&cfg, &ev);
}

/// `<2 ms` SessionStart hook emitting a terse 1-line index pointer for `.panograph/` or `.codegraph/`.
pub fn run_hook_session_start(repo_override: Option<&Path>, harness: HookHarness) -> ExitCode {
    if is_hook_disabled() {
        return ExitCode::SUCCESS;
    }
    let started = Instant::now();
    let raw = read_stdin_bounded();
    let payload = serde_json::from_str::<Value>(raw.trim()).ok();
    let start_dir = payload
        .as_ref()
        .and_then(extract_hook_cwd)
        .or_else(|| repo_override.map(Path::to_path_buf))
        .or_else(|| env::current_dir().ok());
    let Some(start_dir) = start_dir else {
        return ExitCode::SUCCESS;
    };
    let Some((repo_root, state)) = detect_session_repo_state(&start_dir) else {
        return ExitCode::SUCCESS;
    };
    let active_repo_prefix = pano_workspace::resolve_index_root(&start_dir)
        .ok()
        .and_then(|r| r.active_repo_prefix().map(ToString::to_string));
    let owned_msg: String;
    let msg = match state {
        SessionRepoState::Panograph => {
            if let Some(ref pfx) = active_repo_prefix {
                owned_msg = format!(
                    "Repo is indexed in Panograph umbrella (cwd: repo:{pfx}) — default queries all repos, pass scope=\"repo:.\" (or --in-repo .) to narrow."
                );
                owned_msg.as_str()
            } else {
                "Repo is indexed for Panograph (.panograph/) — use pano_query / pano_impact (or pano find / blast / simulate) for symbol and call-graph questions before grepping."
            }
        }
        SessionRepoState::LegacyCodegraph => {
            "WARN: Repo uses legacy .codegraph/ (opened strictly read-only by Panograph; new edits do NOT auto-sync and Tree-sitter .scm/worktree overlays are inactive). Use pano_query / pano find now, and tell the user / ask before running 'pano init' (or 'pano migrate') to upgrade to .panograph/."
        }
        SessionRepoState::UninitializedCodeRepo => {
            "NOTICE: Code repository is not initialized for Panograph yet (no .panograph/ index). Tell the user and ask before running 'pano init' ('pano index') to initialize .panograph/."
        }
    };
    let rendered = match harness {
        HookHarness::Claude | HookHarness::Codex | HookHarness::Cursor | HookHarness::Gemini => {
            json!({
                "hookSpecificOutput": {
                    "hookEventName": "SessionStart",
                    "additionalContext": msg
                }
            })
            .to_string()
        }
        HookHarness::Agy => json!({
            "injectSteps": [{ "type": "TEXT", "text": msg }]
        })
        .to_string(),
        HookHarness::Omp | HookHarness::Opencode | HookHarness::Pi => msg.to_string(),
    };
    outln!("{rendered}");
    record_hook_telemetry(
        "hook_session",
        harness,
        &repo_root,
        started,
        Some(1),
        rendered.len() + 1,
        None,
    );
    ExitCode::SUCCESS
}

/// `<1.5 ms` native Rust PreToolUse reminder replacing `codegraph-remind.sh`.
///
/// Strictly non-blocking (always exits 0) and performs zero disk writes when silent.
pub fn run_hook_pre_tool(repo_override: Option<&Path>, harness: HookHarness) -> ExitCode {
    if is_hook_disabled() {
        return ExitCode::SUCCESS;
    }
    let started = Instant::now();
    let raw = read_stdin_bounded();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ExitCode::SUCCESS;
    }
    let Ok(payload) = serde_json::from_str::<Value>(trimmed) else {
        return ExitCode::SUCCESS;
    };

    let tool_name = payload
        .get("tool_name")
        .or_else(|| payload.get("toolName"))
        .or_else(|| payload.get("toolCall").and_then(|tc| tc.get("name")))
        .and_then(Value::as_str)
        .unwrap_or("");

    let is_grep = matches!(tool_name, "Grep" | "grep" | "grep_search");
    let is_bash = matches!(tool_name, "Bash" | "bash" | "run_command");
    if !is_grep && !is_bash {
        return ExitCode::SUCCESS;
    }

    let tool_input = payload
        .get("tool_input")
        .or_else(|| payload.get("toolCall").and_then(|tc| tc.get("args")));

    let cwd = extract_hook_cwd(&payload)
        .or_else(|| repo_override.map(Path::to_path_buf))
        .or_else(|| env::current_dir().ok());
    let Some(cwd) = cwd else {
        return ExitCode::SUCCESS;
    };

    let target_path = tool_input.and_then(|ti| {
        ti.get("path")
            .or_else(|| ti.get("Path"))
            .or_else(|| ti.get("SearchPath"))
            .and_then(Value::as_str)
    });

    let mut check_dir = cwd.clone();
    if let Some(tp) = target_path.map(str::trim).filter(|s| !s.is_empty()) {
        let cand = {
            let p = PathBuf::from(tp);
            if p.is_absolute() { p } else { cwd.join(p) }
        };
        if cand.is_dir() {
            check_dir = cand;
        } else if cand.exists() {
            if let Some(parent) = cand.parent() {
                check_dir = parent.to_path_buf();
            }
        }
    }

    let Some((repo_root, _kind)) = find_any_indexed_repo_root(&check_dir) else {
        return ExitCode::SUCCESS;
    };

    let search_pat = if is_grep {
        tool_input
            .and_then(|ti| {
                ti.get("pattern")
                    .or_else(|| ti.get("Query"))
                    .and_then(Value::as_str)
            })
            .map(ToString::to_string)
    } else {
        let cmd_str = tool_input
            .and_then(|ti| {
                ti.get("command")
                    .or_else(|| ti.get("CommandLine"))
                    .and_then(Value::as_str)
            })
            .unwrap_or("");
        extract_bash_grep_pattern(cmd_str)
    };

    let Some(pat) = search_pat.filter(|p| !p.is_empty()) else {
        return ExitCode::SUCCESS;
    };
    if !is_symbol_pattern(&pat) {
        return ExitCode::SUCCESS;
    }

    let msg = "Repo is indexed for Panograph — use pano_query (or pano find) for symbol/call-graph questions before grepping.";
    let rendered = match harness {
        HookHarness::Claude | HookHarness::Codex | HookHarness::Cursor | HookHarness::Gemini => {
            json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "additionalContext": msg
                }
            })
            .to_string()
        }
        HookHarness::Agy => json!({
            "decision": "allow",
            "reason": msg
        })
        .to_string(),
        HookHarness::Omp | HookHarness::Opencode | HookHarness::Pi => msg.to_string(),
    };
    outln!("{rendered}");
    record_hook_telemetry(
        "hook_pre_tool",
        harness,
        &repo_root,
        started,
        Some(1),
        rendered.len() + 1,
        Some(&pat),
    );
    ExitCode::SUCCESS
}

/// Extract the search pattern from a shell command invoking `rg`, `grep`, `egrep`, or `fgrep`.
/// Returns `None` when the command invokes `pano` or `codegraph explore`.
pub(crate) fn extract_bash_grep_pattern(cmd: &str) -> Option<String> {
    let tokens = tokenize_shell_words(cmd);
    if tokens.is_empty() {
        return None;
    }

    // Never fire on commands invoking `pano` or `codegraph explore`.
    for (idx, tok) in tokens.iter().enumerate() {
        let at_cmd_pos = idx == 0 || matches!(tokens[idx - 1].as_str(), ";" | "&" | "&&" | "|" | "||");
        if at_cmd_pos && tok == "pano" {
            return None;
        }
        if at_cmd_pos
            && tok == "codegraph"
            && tokens.get(idx + 1).map(String::as_str) == Some("explore")
        {
            return None;
        }
    }

    // Locate the first rg / grep / egrep / fgrep invocation in command position.
    let mut grep_idx = None;
    for (idx, tok) in tokens.iter().enumerate() {
        let at_cmd_pos = idx == 0 || matches!(tokens[idx - 1].as_str(), ";" | "&" | "&&" | "|" | "||");
        if at_cmd_pos && matches!(tok.as_str(), "rg" | "grep" | "egrep" | "fgrep") {
            grep_idx = Some(idx);
            break;
        }
    }
    let start = grep_idx? + 1;

    let mut skip_next = false;
    let mut take_next = false;
    let mut after_ddash = false;

    for tok in &tokens[start..] {
        if matches!(tok.as_str(), "&&" | "||" | ";" | "|" | ">" | "<") {
            break;
        }
        if take_next {
            return Some(tok.clone());
        }
        if skip_next {
            skip_next = false;
            continue;
        }
        if after_ddash {
            return Some(tok.clone());
        }
        if tok == "--" {
            after_ddash = true;
            continue;
        }
        if tok == "-e" || tok == "--regexp" {
            take_next = true;
            continue;
        }
        if let Some(rest) = tok.strip_prefix("--regexp=") {
            return Some(rest.to_string());
        }
        if matches!(
            tok.as_str(),
            "-g" | "--glob"
                | "--iglob"
                | "-t"
                | "--type"
                | "-T"
                | "--type-not"
                | "-A"
                | "-B"
                | "-C"
                | "-m"
                | "--max-count"
                | "--max-depth"
                | "-f"
                | "--file"
                | "--include"
                | "--exclude"
                | "--exclude-dir"
                | "-j"
                | "--threads"
                | "--color"
                | "--sort"
                | "-d"
        ) {
            skip_next = true;
            continue;
        }
        if tok.starts_with('-') {
            continue;
        }
        return Some(tok.clone());
    }
    None
}

fn tokenize_shell_words(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        // Two-char shell operators
        if i + 1 < bytes.len() {
            let pair = &input[i..i + 2];
            if matches!(pair, "&&" | "||") {
                out.push(pair.to_string());
                i += 2;
                continue;
            }
        }
        // Single-char shell operators
        if matches!(bytes[i], b';' | b'|' | b'&' | b'>' | b'<') {
            out.push((bytes[i] as char).to_string());
            i += 1;
            continue;
        }
        let mut word = String::new();
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b';' | b'|' | b'&' | b'>' | b'<')
        {
            match bytes[i] {
                b'\'' => {
                    i += 1;
                    let start = i;
                    while i < bytes.len() && bytes[i] != b'\'' {
                        i += 1;
                    }
                    word.push_str(&input[start..i]);
                    if i < bytes.len() {
                        i += 1;
                    }
                }
                b'"' => {
                    i += 1;
                    while i < bytes.len() && bytes[i] != b'"' {
                        if bytes[i] == b'\\' && i + 1 < bytes.len() {
                            i += 1;
                            word.push(bytes[i] as char);
                            i += 1;
                        } else {
                            let ch = input[i..].chars().next().unwrap();
                            word.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                }
                b'\\' if i + 1 < bytes.len() => {
                    i += 1;
                    let ch = input[i..].chars().next().unwrap();
                    word.push(ch);
                    i += ch.len_utf8();
                }
                _ => {
                    let ch = input[i..].chars().next().unwrap();
                    word.push(ch);
                    i += ch.len_utf8();
                }
            }
        }
        if !word.is_empty() {
            out.push(word);
        }
    }
    out
}

/// Decide whether a grep pattern looks like a code symbol, declaration, or method call.
///
/// Mirrors `codegraph-remind.sh` plus `SCREAMING_SNAKE` and `.method(` patterns while
/// staying silent on URLs, file paths, config keys (`server.port`), plain lowercase words,
/// and multi-word log prose.
pub(crate) fn is_symbol_pattern(raw: &str) -> bool {
    if raw.is_empty() || raw.contains("://") {
        return false;
    }

    // Strip optional leading/trailing regex anchors & word boundaries.
    let mut s = raw;
    if let Some(rest) = s.strip_prefix('^') {
        s = rest;
    }
    if let Some(rest) = s.strip_prefix(r"\b") {
        s = rest;
    }
    if let Some(rest) = s.strip_prefix(r"\<") {
        s = rest;
    }
    if let Some(rest) = s.strip_suffix('$') {
        s = rest;
    }
    if let Some(rest) = s.strip_suffix(r"\b") {
        s = rest;
    }
    if let Some(rest) = s.strip_suffix(r"\>") {
        s = rest;
    }
    if s.is_empty() {
        return false;
    }

    // 1. Code declaration prefixes (`func Foo`, `def bar`, `pub async fn baz`, `class Qux`, ...)
    let mut rest_decl = s.trim_start();
    for modifier in ["pub", "export", "async"] {
        if let Some(after) = rest_decl.strip_prefix(modifier)
            && after.starts_with(char::is_whitespace)
        {
            rest_decl = after.trim_start();
        }
    }
    for kw in [
        "function",
        "interface",
        "struct",
        "class",
        "trait",
        "func",
        "type",
        "enum",
        "impl",
        "def",
        "fn",
    ] {
        if let Some(after) = rest_decl.strip_prefix(kw)
            && after.starts_with(char::is_whitespace)
        {
            let name = after.trim_start();
            let first = name.chars().next();
            if first.is_some_and(|c| c.is_ascii_alphabetic() || c == '_') {
                return true;
            }
        }
    }

    // 2. Method-call patterns like `.handleRequest(` or `\.map\(` (must end with `(` or `\(`
    //    so config keys like `server.port` remain rejected!).
    if let Some(after_dot) = s.strip_prefix(r"\.").or_else(|| s.strip_prefix('.')) {
        if let Some(method_name) = after_dot
            .strip_suffix(r"\(")
            .or_else(|| after_dot.strip_suffix('('))
        {
            if is_ident_word(method_name) {
                return true;
            }
        }
    }

    // 3. Reject spaces, paths, dots, dashes, and log/config punctuation.
    if s.chars().any(|c| {
        c.is_whitespace() || matches!(c, '/' | '.' | '-' | ';' | '!' | '?' | ',' | '=' | '@' | '#')
    }) {
        return false;
    }

    // Strip optional trailing call paren (`handleRequest(` or `handleRequest\(`).
    let core = s.strip_suffix(r"\(").or_else(|| s.strip_suffix('(')).unwrap_or(s);
    if core.is_empty() {
        return false;
    }

    // 4. C++/Rust scoped symbols (`Foo::bar`, `crate::mod::fn`).
    if core.contains(':') {
        let parts: Vec<&str> = core.split("::").collect();
        return parts.len() >= 2 && parts.iter().all(|p| is_ident_word(p));
    }

    if !is_ident_word(core) {
        return false;
    }

    // 5. camelCase (starts lowercase, has >= 1 uppercase, only ASCII alnum)
    let first_b = core.as_bytes()[0];
    if first_b.is_ascii_lowercase()
        && core.bytes().all(|b| b.is_ascii_alphanumeric())
        && core.bytes().any(|b| b.is_ascii_uppercase())
    {
        return true;
    }

    // 6. PascalCase (starts uppercase, has >= 1 lowercase, only ASCII alnum)
    if first_b.is_ascii_uppercase()
        && core.bytes().all(|b| b.is_ascii_alphanumeric())
        && core.bytes().any(|b| b.is_ascii_lowercase())
    {
        return true;
    }

    // 7. snake_case (`_?foo_bar`)
    let no_lead = core.strip_prefix('_').unwrap_or(core);
    if no_lead.contains('_') {
        let segs: Vec<&str> = no_lead.split('_').collect();
        if segs.len() >= 2
            && segs[0]
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase())
            && segs
                .iter()
                .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
        {
            return true;
        }
        // 8. SCREAMING_SNAKE (`MAX_RETRIES`, `DB_URL`)
        if segs.len() >= 2
            && segs[0]
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_uppercase())
            && segs
                .iter()
                .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
        {
            return true;
        }
    }

    false
}

fn is_ident_word(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn run_hook_direct(
    repo_override: Option<&Path>,
    harness: HookHarness,
    deadline_ms: u64,
) -> ExitCode {
    if is_hook_disabled() {
        return ExitCode::SUCCESS;
    }

    let started = Instant::now();
    let deadline = Duration::from_millis(deadline_ms.max(1));

    // Read stdin safely without blocking on an interactive TTY.
    let raw_stdin = if io::stdin().is_terminal() {
        String::new()
    } else {
        let mut buf = String::new();
        let mut limited = io::stdin().take(MAX_STDIN_BYTES);
        if limited.read_to_string(&mut buf).is_err() {
            return ExitCode::SUCCESS;
        }
        buf
    };

    let trimmed = raw_stdin.trim();
    if trimmed.is_empty() {
        return ExitCode::SUCCESS;
    }

    let payload: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(_) => return ExitCode::SUCCESS,
    };

    // Agy turn gate: skip whenever `invocationNum > 0`.
    if harness == HookHarness::Agy && agy_invocation_num(&payload).is_some_and(|n| n > 0) {
        return ExitCode::SUCCESS;
    }

    let start_dir = extract_hook_cwd(&payload)
        .or_else(|| repo_override.map(Path::to_path_buf))
        .or_else(|| env::current_dir().ok());
    let Some(start_dir) = start_dir else {
        return ExitCode::SUCCESS;
    };

    let Some((repo_root, active_repo_prefix)) = find_indexed_repo_root(&start_dir) else {
        return ExitCode::SUCCESS;
    };

    if started.elapsed() >= deadline {
        return ExitCode::SUCCESS;
    }

    // Fast mmap probe on `snapshots/graph.<epoch>.cg` (+ optional `delta.cg`) BEFORE touching SQLite.
    let panograph_dir = repo_root.join(".panograph");
    let manifest_path = panograph_dir.join(CURRENT_MANIFEST_FILE);
    let Ok(manifest) = CurrentManifest::read_from(&manifest_path) else {
        return ExitCode::SUCCESS;
    };

    let graph_path = panograph_dir
        .join("snapshots")
        .join(manifest.base_graph_filename());
    let Ok(snap) = CgSnapshot::open_fast(&graph_path) else {
        return ExitCode::SUCCESS;
    };

    let prompt_text = extract_prompt_text(&payload);
    let diff_paths = extract_diff_paths(&payload);
    let tokens = extract_candidate_tokens(&prompt_text);

    let mut matched_nids: Vec<NodeId> = Vec::new();
    let mut seen_nids: HashSet<NodeId> = HashSet::new();

    // 1. Exact & segment FST probes on prompt tokens.
    for tok in &tokens {
        if started.elapsed() >= deadline {
            return ExitCode::SUCCESS;
        }
        let mut hits = snap.lookup_exact(tok);
        if hits.is_empty() && tok.len() >= 4 {
            hits = snap.lookup_segment(&tok.to_ascii_lowercase());
        }
        for nid in hits.into_iter().take(6) {
            if seen_nids.insert(nid) {
                matched_nids.push(nid);
            }
            if matched_nids.len() >= 8 {
                break;
            }
        }
        if matched_nids.len() >= 8 {
            break;
        }
    }

    // 2. Diff file path hints from payload (if any) via `FST_REV_PATHS`.
    if matched_nids.len() < 8 && !diff_paths.is_empty() {
        let mut target_fids = HashSet::new();
        for p in diff_paths.iter().take(6) {
            for fid in snap.lookup_path_suffix(p) {
                target_fids.insert(fid);
            }
        }
        if !target_fids.is_empty() {
            for nid in snap
                .nids_matching_files(|fid| target_fids.contains(&fid))
                .into_iter()
                .take(6)
            {
                if seen_nids.insert(nid) {
                    matched_nids.push(nid);
                }
            }
        }
    }

    // 3. Also inspect live `snapshots/delta.<epoch>.<seq>.cg` or `overlay.cg` (pure mmap, `<0.1 ms`).
    if matched_nids.is_empty() {
        let delta_candidate = CurrentManifest::read_from(&panograph_dir.join(CURRENT_MANIFEST_FILE))
            .ok()
            .and_then(|m| m.delta_graph_filename())
            .map(|name| panograph_dir.join("snapshots").join(name))
            .filter(|p| p.is_file())
            .or_else(|| {
                let ov = panograph_dir.join("overlay.cg");
                ov.is_file().then_some(ov)
            });
        if let Some(delta_path) = delta_candidate {
            if let Ok(delta) = DeltaGraph::open(&delta_path) {
                for &nid in delta.added_nodes.keys().take(4) {
                    if seen_nids.insert(nid) {
                        matched_nids.push(nid);
                    }
                }
            }
        }
    }

    // Zero hits -> exit 0 cleanly without ever opening SQLite.
    if matched_nids.is_empty() || started.elapsed() >= deadline {
        return ExitCode::SUCCESS;
    }

    // Collect 1-hop neighbors and 2-hop static test callers purely from `mmap` CSR!
    let seeds: Vec<NodeId> = matched_nids.into_iter().take(5).collect();
    let mut callers_by_seed: Vec<Vec<NodeId>> = Vec::with_capacity(seeds.len());
    let mut callees_by_seed: Vec<Vec<NodeId>> = Vec::with_capacity(seeds.len());
    let mut needed_nids: HashSet<NodeId> = seeds.iter().copied().collect();

    for &nid in &seeds {
        let mut callers = Vec::new();
        for edge in snap.reverse_neighbors(nid) {
            if edge.kind == EdgeKind::Contains {
                continue;
            }
            if !callers.contains(&edge.peer) {
                callers.push(edge.peer);
                needed_nids.insert(edge.peer);
            }
            if callers.len() >= 3 {
                break;
            }
        }
        callers_by_seed.push(callers);

        let mut callees = Vec::new();
        for edge in snap.forward_neighbors(nid) {
            if edge.kind == EdgeKind::Contains {
                continue;
            }
            if !callees.contains(&edge.peer) {
                callees.push(edge.peer);
                needed_nids.insert(edge.peer);
            }
            if callees.len() >= 3 {
                break;
            }
        }
        callees_by_seed.push(callees);
    }

    let static_tests = find_static_tests_from_mmap(&snap, &seeds, 2);
    for &tnid in &static_tests {
        needed_nids.insert(tnid);
    }

    if started.elapsed() >= deadline {
        return ExitCode::SUCCESS;
    }

    // Open `panograph.db` strictly read-only and fetch ONLY the ~15 needed NodeIds in O(1)!
    let db_path = panograph_dir.join("panograph.db");
    let Ok(db) = open_db_ro(&db_path, &RoOpenOptions::default()) else {
        return ExitCode::SUCCESS;
    };

    let obs_tests = fetch_observed_tests(&db, &seeds);
    for &tnid in &obs_tests {
        needed_nids.insert(tnid);
    }

    let meta_map = fetch_node_metas(&db, &needed_nids);
    if meta_map.is_empty() {
        return ExitCode::SUCCESS;
    }

    // Prioritize matches inside the caller's active nested repo when inside an umbrella.
    let mut seeds = seeds;
    if let Some(ref pfx) = active_repo_prefix {
        let pfx_slash = format!("{}/", pfx.trim_matches('/'));
        let mut order: Vec<usize> = (0..seeds.len()).collect();
        order.sort_by_key(|&i| {
            let in_active = meta_map
                .get(&seeds[i])
                .is_some_and(|m| m.file_path.starts_with(&pfx_slash));
            u8::from(!in_active)
        });
        seeds = order.iter().map(|&i| seeds[i]).collect();
        callers_by_seed = order
            .iter()
            .map(|&i| callers_by_seed[i].clone())
            .collect();
        callees_by_seed = order
            .iter()
            .map(|&i| callees_by_seed[i].clone())
            .collect();
    }

    let skeleton = build_skeleton_fast(
        manifest.epoch,
        &seeds,
        &callers_by_seed,
        &callees_by_seed,
        &obs_tests,
        &static_tests,
        &meta_map,
    );
    if skeleton.is_empty() {
        return ExitCode::SUCCESS;
    }

    let rendered = format_harness_output(harness, &skeleton);
    if !rendered.is_empty() {
        outln!("{rendered}");
        record_hook_telemetry(
            "hook_prompt",
            harness,
            &repo_root,
            started,
            Some(seeds.len()),
            rendered.len() + 1,
            Some(&prompt_text),
        );
    }

    ExitCode::SUCCESS
}

struct FastNodeMeta {
    name: String,
    qualified_name: String,
    kind: NodeKind,
    file_path: String,
    start_line: u32,
    signature: Option<String>,
}

fn find_static_tests_from_mmap(snap: &CgSnapshot, seeds: &[NodeId], max_depth: u8) -> Vec<NodeId> {
    let mut visited: HashSet<NodeId> = seeds.iter().copied().collect();
    let mut queue: VecDeque<(NodeId, u8)> = seeds.iter().map(|&n| (n, 0)).collect();
    let mut tests = Vec::new();

    while let Some((cur, depth)) = queue.pop_front() {
        if depth > 0 {
            if let Some(rec) = snap.get_node(cur) {
                if (rec.flags & NODE_FLAG_TEST) != 0 {
                    tests.push(cur);
                    if tests.len() >= 4 {
                        break;
                    }
                    continue;
                }
            }
        }
        if depth >= max_depth {
            continue;
        }
        for edge in snap.reverse_neighbors(cur) {
            if edge.kind == EdgeKind::Contains {
                continue;
            }
            if visited.insert(edge.peer) {
                queue.push_back((edge.peer, depth + 1));
            }
        }
    }
    tests
}

fn fetch_observed_tests(db: &PanoDb, seeds: &[NodeId]) -> Vec<NodeId> {
    if seeds.is_empty() {
        return Vec::new();
    }
    let in_clause = seeds
        .iter()
        .map(|n| n.raw().to_string())
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "SELECT DISTINCT test_nid FROM observed_edges WHERE dst_nid IN ({in_clause}) AND test_nid != 0 LIMIT 4"
    );
    let Ok(mut stmt) = db.conn().prepare(&sql) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |row| row.get::<_, i64>(0)) else {
        return Vec::new();
    };
    rows.filter_map(|r| r.ok())
        .filter_map(|v| u32::try_from(v).ok().map(NodeId))
        .collect()
}

fn fetch_node_metas(db: &PanoDb, nids: &HashSet<NodeId>) -> HashMap<NodeId, FastNodeMeta> {
    let mut map = HashMap::with_capacity(nids.len());
    if nids.is_empty() {
        return map;
    }
    let in_clause = nids
        .iter()
        .map(|n| n.raw().to_string())
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "SELECT n.nid, n.name, n.qualified_name, n.kind, n.start_line, n.signature, f.path \
         FROM nodes n JOIN files f ON f.file_id = n.file_id \
         WHERE n.nid IN ({in_clause})"
    );
    let Ok(mut stmt) = db.conn().prepare(&sql) else {
        return map;
    };
    let Ok(rows) = stmt.query_map([], |row| {
        let nid_raw: i64 = row.get(0)?;
        let name: String = row.get(1)?;
        let qualified_name: String = row.get(2)?;
        let kind_raw: i64 = row.get(3)?;
        let start_line: i64 = row.get(4)?;
        let signature: Option<String> = row.get(5)?;
        let file_path: String = row.get(6)?;
        Ok((
            nid_raw,
            name,
            qualified_name,
            kind_raw,
            start_line,
            signature,
            file_path,
        ))
    }) else {
        return map;
    };

    for row in rows.flatten() {
        let (nid_raw, name, qualified_name, kind_raw, start_line, signature, file_path) = row;
        if let Ok(raw_u32) = u32::try_from(nid_raw) {
            let kind = u8::try_from(kind_raw)
                .ok()
                .and_then(NodeKind::from_u8)
                .unwrap_or(NodeKind::Function);
            map.insert(
                NodeId(raw_u32),
                FastNodeMeta {
                    name,
                    qualified_name,
                    kind,
                    file_path,
                    start_line: u32::try_from(start_line).unwrap_or(1),
                    signature,
                },
            );
        }
    }
    map
}

fn build_skeleton_fast(
    epoch: u64,
    seeds: &[NodeId],
    callers_by_seed: &[Vec<NodeId>],
    callees_by_seed: &[Vec<NodeId>],
    obs_tests: &[NodeId],
    static_tests: &[NodeId],
    meta_map: &HashMap<NodeId, FastNodeMeta>,
) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(out, "[pano] 1-hop skeleton (epoch {epoch}):");

    let mut emitted_syms = 0usize;
    for (idx, &nid) in seeds.iter().enumerate() {
        let Some(detail) = meta_map.get(&nid) else {
            continue;
        };
        emitted_syms += 1;
        let sig = detail
            .signature
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&detail.qualified_name);
        let _ = writeln!(
            out,
            "* {} ({}) {}:{} — {}",
            detail.name,
            detail.kind.as_str(),
            detail.file_path,
            detail.start_line,
            truncate_chars(sig, 80)
        );

        let callers: Vec<String> = callers_by_seed
            .get(idx)
            .into_iter()
            .flatten()
            .filter_map(|cnid| meta_map.get(cnid))
            .map(|p| format!("{}@{}:{}", p.name, p.file_path, p.start_line))
            .collect();
        if !callers.is_empty() {
            let _ = writeln!(out, "  <- {}", callers.join(", "));
        }

        let callees: Vec<String> = callees_by_seed
            .get(idx)
            .into_iter()
            .flatten()
            .filter_map(|cnid| meta_map.get(cnid))
            .map(|p| format!("{}@{}:{}", p.name, p.file_path, p.start_line))
            .collect();
        if !callees.is_empty() {
            let _ = writeln!(out, "  -> {}", callees.join(", "));
        }
    }

    if emitted_syms == 0 {
        return String::new();
    }

    let mut test_entries = Vec::new();
    let mut seen_tests = HashSet::new();
    for &tnid in obs_tests {
        if seen_tests.insert(tnid) {
            if let Some(m) = meta_map.get(&tnid) {
                test_entries.push(format!("[OBS] {} ({})", m.name, m.file_path));
            }
        }
    }
    for &tnid in static_tests {
        if test_entries.len() >= 4 {
            break;
        }
        if seen_tests.insert(tnid) {
            if let Some(m) = meta_map.get(&tnid) {
                test_entries.push(format!("[STATIC] {} ({})", m.name, m.file_path));
            }
        }
    }
    if !test_entries.is_empty() {
        let _ = writeln!(out, "TESTS: {}", test_entries.join("; "));
    }

    out.trim_end().to_string()
}

fn is_hook_disabled() -> bool {
    env::var("PANO_NO_HOOK").is_ok_and(|v| {
        let t = v.trim();
        t == "1" || t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("yes")
    })
}

fn agy_invocation_num(payload: &Value) -> Option<u64> {
    payload
        .get("invocationNum")
        .or_else(|| payload.get("invocation_num"))
        .or_else(|| payload.get("context").and_then(|c| c.get("invocationNum")))
        .or_else(|| payload.get("turn").and_then(|t| t.get("invocationNum")))
        .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
}

fn extract_hook_cwd(payload: &Value) -> Option<PathBuf> {
    for key in [
        "cwd",
        "working_directory",
        "workspace_root",
        "repo_root",
        "project_path",
    ] {
        if let Some(s) = payload.get(key).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                let p = PathBuf::from(trimmed);
                if p.is_dir() {
                    return Some(p);
                }
            }
        }
    }
    if let Some(arr) = payload.get("workspacePaths").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    let p = PathBuf::from(trimmed);
                    if p.is_dir() {
                        return Some(p);
                    }
                }
            }
        }
    }
    None
}

fn extract_prompt_text(payload: &Value) -> String {
    let mut out = String::new();
    for key in [
        "prompt",
        "user_prompt",
        "userPrompt",
        "message",
        "text",
        "input",
        "query",
        "content",
    ] {
        if let Some(s) = payload.get(key).and_then(Value::as_str) {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(s);
        }
    }
    out
}

fn extract_diff_paths(payload: &Value) -> Vec<String> {
    let mut paths = Vec::new();
    for key in ["changed_files", "diff_files", "files"] {
        if let Some(arr) = payload.get(key).and_then(Value::as_array) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    let t = s.trim().replace('\\', "/");
                    if !t.is_empty() {
                        paths.push(t);
                    }
                }
            }
        }
    }
    if let Some(s) = payload.get("active_file").and_then(Value::as_str) {
        let t = s.trim().replace('\\', "/");
        if !t.is_empty() {
            paths.push(t);
        }
    }
    paths
}

fn extract_candidate_tokens(prompt: &str) -> Vec<String> {
    let mut raw_tokens = Vec::new();
    let mut seen = HashSet::new();

    for word in prompt.split(|c: char| {
        !(c.is_ascii_alphanumeric() || c == '_' || c == ':' || c == '.' || c == '-')
    }) {
        let cleaned = word.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
        if cleaned.len() < 3 || cleaned.len() > 96 {
            continue;
        }
        let mut parts = vec![cleaned];
        if cleaned.contains("::") {
            parts.extend(cleaned.split("::").filter(|p| p.len() >= 3));
        }
        if cleaned.contains('.') {
            parts.extend(cleaned.split('.').filter(|p| p.len() >= 3));
        }

        for part in parts {
            if part.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let lower = part.to_ascii_lowercase();
            if STOP_WORDS.contains(&lower.as_str()) {
                continue;
            }
            let is_ident_like = part.contains('_')
                || part.chars().any(|c| c.is_ascii_uppercase())
                || part.contains("::")
                || part.len() >= 4;
            if is_ident_like && seen.insert(part.to_string()) {
                raw_tokens.push(part.to_string());
            }
        }
    }

    raw_tokens.sort_by_key(|t| {
        let score: u8 = if t.contains("::") || t.contains('_') {
            0
        } else if t.chars().any(|c| c.is_ascii_uppercase()) {
            1
        } else {
            2
        };
        (score, std::cmp::Reverse(t.len()))
    });
    raw_tokens.truncate(16);
    raw_tokens
}

fn find_indexed_repo_root(start: &Path) -> Option<(PathBuf, Option<String>)> {
    let resolved = pano_workspace::resolve_index_root(start).ok()?;
    let active_prefix = resolved.active_repo_prefix().map(ToString::to_string);
    match resolved {
        pano_workspace::ResolvedIndex::Local { repo_root, .. } => Some((repo_root, active_prefix)),
        pano_workspace::ResolvedIndex::WorktreeOverlay {
            wt_root,
            base_root,
            ..
        } => {
            if wt_root
                .join(".panograph")
                .join(pano_storage::manifest::WORKTREE_MANIFEST_FILE)
                .is_file()
            {
                Some((wt_root, active_prefix))
            } else {
                Some((base_root, active_prefix))
            }
        }
        pano_workspace::ResolvedIndex::UmbrellaChild { umbrella_root, .. } => {
            Some((umbrella_root, active_prefix))
        }
        _ => None,
    }
}

fn format_harness_output(harness: HookHarness, skeleton: &str) -> String {
    match harness {
        HookHarness::Agy => {
            let mut limit = MAX_OUTPUT_BYTES.saturating_sub(96);
            loop {
                let body = truncate_utf8_bytes(skeleton, limit);
                let payload = json!({
                    "injectSteps": [
                        {
                            "type": "TEXT",
                            "text": body
                        }
                    ]
                })
                .to_string();
                if payload.len() <= MAX_OUTPUT_BYTES || limit <= 64 {
                    return payload;
                }
                limit = limit.saturating_sub(96);
            }
        }
        HookHarness::Claude | HookHarness::Codex | HookHarness::Cursor | HookHarness::Gemini => {
            let mut limit = MAX_OUTPUT_BYTES.saturating_sub(140);
            loop {
                let body = truncate_utf8_bytes(skeleton, limit);
                let payload = json!({
                    "hookSpecificOutput": {
                        "hookEventName": "UserPromptSubmit",
                        "additionalContext": body
                    }
                })
                .to_string();
                if payload.len() <= MAX_OUTPUT_BYTES || limit <= 64 {
                    return payload;
                }
                limit = limit.saturating_sub(96);
            }
        }
        HookHarness::Omp | HookHarness::Opencode | HookHarness::Pi => {
            truncate_utf8_bytes(skeleton, MAX_OUTPUT_BYTES).to_string()
        }
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut iter = s.chars();
    let collected: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_some() {
        format!("{collected}...")
    } else {
        collected
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    if let Some(nl) = s[..end].rfind('\n') {
        if nl >= end / 2 {
            return &s[..nl];
        }
    }
    &s[..end]
}
