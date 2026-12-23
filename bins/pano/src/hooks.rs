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

use pano_core::{EdgeKind, NodeId, NodeKind};
use pano_storage::cg_format::NODE_FLAG_TEST;
use pano_storage::manifest::CURRENT_MANIFEST_FILE;
use pano_storage::{CgSnapshot, CurrentManifest, DeltaGraph, PanoDb, RoOpenOptions, open_db_ro};
use serde_json::{Value, json};

use crate::cli::{Cli, HookArgs, HookHarness};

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
    run_hook_direct(cli.repo.as_deref(), args.harness, args.deadline_ms)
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

    let Some(repo_root) = find_indexed_repo_root(&start_dir) else {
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

    // 3. Also inspect live `delta.cg` (pure mmap, `<0.1 ms`) when prompt tokens didn't hit base.
    if matched_nids.is_empty() {
        let delta_path = panograph_dir.join("delta.cg");
        if delta_path.is_file() {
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
        println!("{rendered}");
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

fn find_indexed_repo_root(start: &Path) -> Option<PathBuf> {
    let mut cur = start.to_path_buf();
    for _ in 0..MAX_WALK_UP_DEPTH {
        if cur.join(".panograph").join(CURRENT_MANIFEST_FILE).is_file() {
            return Some(cur);
        }
        if !cur.pop() {
            break;
        }
    }
    None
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
        HookHarness::Claude => {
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
        HookHarness::Codex | HookHarness::Omp | HookHarness::Opencode | HookHarness::Pi => {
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
