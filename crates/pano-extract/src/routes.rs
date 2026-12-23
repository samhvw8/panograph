//! Deterministic single-file framework route extraction (`NodeKind::Route`).
//!
//! Covers filesystem-routed web frameworks and Python decorator-routed APIs directly during
//! extraction so `NodeKind::Route` nodes carry exact spans, deterministic `NodeId`s, and
//! `Calls` references to their handler symbols:
//! - SvelteKit: `**/routes/**/+server.{ts,js,mts,mjs}` and `+page.server.{ts,js,mts,mjs}`
//! - Next.js: `**/app/**/route.{ts,js,mts,mjs}` and `**/pages/api/**/*.{ts,js,mts,mjs}`
//! - FastAPI / Starlette / Flask: `@<router>.(get|post|put|patch|delete|head|options|route|api_route)(...)`

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use pano_core::{EdgeFlags, EdgeKind, NodeKind, Span};
use regex::Regex;

use crate::{ExtractedNode, ExtractedRef, ids};

const SVELTEKIT_HTTP_VERBS: &[&str] = &[
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "fallback",
];

const NEXTJS_HTTP_VERBS: &[&str] = &[
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS",
];

static RE_JS_EXPORT_DECL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\bexport\s+(?:const|let|var|(?:async\s+)?function)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|fallback|load|actions)\b",
    )
    .expect("valid JS export verb regex")
});

static RE_JS_EXPORT_LIST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bexport\s*\{([^}]+)\}").expect("valid JS export list regex")
});

static RE_PY_ROUTER_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:APIRouter|Blueprint)\s*\(([^)]*)\)"#,
    )
    .expect("valid Python router prefix regex")
});

static RE_PY_PREFIX_KW: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(?:url_)?prefix\s*=\s*['"]([^'"]*)['"]"#).expect("valid prefix kw regex")
});

static RE_PY_CONST_STR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[^=\n]+)?=\s*[rRfF]?['"]([^'"\n]*)['"]"#)
        .expect("valid Python const string regex")
});

static RE_PY_DECORATOR_HEAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^[ \t]*@([A-Za-z_][A-Za-z0-9_]*)\.(get|post|put|patch|delete|head|options|route|api_route)\s*\(",
    )
    .expect("valid Python route decorator regex")
});

static RE_PY_METHODS_KW: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\bmethods\s*=\s*[\[\(]([^\]\)]+)[\]\)]"#).expect("valid Python methods kw regex")
});

static RE_QUOTED_WORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"['"]([A-Za-z]+)['"]"#).expect("valid quoted method regex")
});

static RE_PY_FIRST_LITERAL_ARG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*(?:(?:path|rule)\s*=\s*)?[rRfF]?(?:"([^"\n]*)"|'([^'\n]*)')"#)
        .expect("valid Python literal route arg regex")
});

static RE_PY_FIRST_IDENT_ARG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:(?:path|rule)\s*=\s*)?([A-Za-z_][A-Za-z0-9_.]*)\s*(?:,|\)|$)")
        .expect("valid Python ident route arg regex")
});

/// Append single-file framework `NodeKind::Route` nodes and `Calls` references to `nodes`/`refs`.
pub(crate) fn append_framework_routes(
    rel_path: &str,
    language: &str,
    content: &str,
    file_is_test: bool,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let file_key = nodes
        .iter()
        .find(|n| n.kind == NodeKind::File)
        .map_or_else(|| ids::file_node_id(rel_path), |n| n.local_key.clone());

    match language {
        "typescript" | "javascript" | "tsx" | "jsx" => {
            extract_sveltekit_routes(rel_path, content, file_is_test, &file_key, nodes, refs);
            extract_nextjs_routes(rel_path, content, file_is_test, &file_key, nodes, refs);
        }
        "python" => {
            extract_python_decorator_routes(
                rel_path,
                content,
                file_is_test,
                &file_key,
                nodes,
                refs,
            );
        }
        _ => {}
    }
}

/// Convert a SvelteKit route file path (e.g. `web/src/routes/(app)/api/transcripts/[id]/+server.ts`)
/// into its URL route path (`/api/transcripts/[id]`).
#[must_use]
pub(crate) fn file_path_to_sveltekit_route(rel_path: &str) -> Option<String> {
    let norm = rel_path.replace('\\', "/");
    let after = if let Some(idx) = norm.find("/routes/") {
        &norm[idx + "/routes/".len()..]
    } else {
        norm.strip_prefix("routes/")?
    };

    let dir_part = match after.rfind('/') {
        Some(slash) => &after[..slash],
        None => "",
    };

    let segs: Vec<&str> = dir_part
        .split('/')
        .filter(|s| !s.is_empty() && !(s.starts_with('(') && s.ends_with(')')))
        .collect();

    if segs.is_empty() {
        Some("/".to_owned())
    } else {
        Some(format!("/{}", segs.join("/")))
    }
}

/// Convert a Next.js App Router `route.{ts,js}` path into its URL route path.
#[must_use]
pub(crate) fn file_path_to_nextjs_app_route(rel_path: &str) -> Option<String> {
    let norm = rel_path.replace('\\', "/");
    let after = if let Some(idx) = norm.find("/app/") {
        &norm[idx + "/app/".len()..]
    } else {
        norm.strip_prefix("app/")?
    };

    let dir_part = match after.rfind('/') {
        Some(slash) => &after[..slash],
        None => "",
    };

    let segs: Vec<&str> = dir_part
        .split('/')
        .filter(|s| !s.is_empty() && !(s.starts_with('(') && s.ends_with(')')))
        .collect();

    if segs.is_empty() {
        Some("/".to_owned())
    } else {
        Some(format!("/{}", segs.join("/")))
    }
}

/// Convert a Next.js Pages API route path (`**/pages/api/**/*.{ts,js}`) into its URL route path.
#[must_use]
pub(crate) fn file_path_to_nextjs_pages_api_route(rel_path: &str) -> Option<String> {
    let norm = rel_path.replace('\\', "/");
    let after_pages = if let Some(idx) = norm.find("/pages/api/") {
        &norm[idx + "/pages/".len()..]
    } else if norm.starts_with("pages/api/") {
        &norm["pages/".len()..]
    } else {
        return None;
    };

    let mut stripped = after_pages;
    for ext in [".ts", ".js", ".mts", ".mjs", ".tsx", ".jsx"] {
        if let Some(s) = stripped.strip_suffix(ext) {
            stripped = s;
            break;
        }
    }
    if stripped.ends_with(".d") || stripped.contains(".test") || stripped.contains(".spec") {
        return None;
    }
    let stripped = stripped.strip_suffix("/index").unwrap_or(stripped);
    let trimmed = stripped.trim_matches('/');
    if trimmed.is_empty() {
        Some("/".to_owned())
    } else {
        Some(format!("/{trimmed}"))
    }
}

fn extract_sveltekit_routes(
    rel_path: &str,
    content: &str,
    file_is_test: bool,
    file_key: &str,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let base = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let is_server_endpoint = matches!(
        base,
        "+server.ts" | "+server.js" | "+server.mts" | "+server.mjs"
    );
    let is_page_server = matches!(
        base,
        "+page.server.ts" | "+page.server.js" | "+page.server.mts" | "+page.server.mjs"
    );
    if !is_server_endpoint && !is_page_server {
        return;
    }

    let Some(route_path) = file_path_to_sveltekit_route(rel_path) else {
        return;
    };

    let exported_handlers = collect_js_exported_handlers(content, nodes);

    if is_server_endpoint {
        for (exported_name, target_name, line) in exported_handlers {
            if !SVELTEKIT_HTTP_VERBS.contains(&exported_name.as_str()) {
                continue;
            }
            let method = if exported_name == "fallback" {
                "ANY"
            } else {
                exported_name.as_str()
            };
            push_route_node(
                rel_path,
                file_key,
                file_is_test,
                method,
                &route_path,
                line,
                Some(&target_name),
                nodes,
                refs,
            );
        }
    } else if is_page_server {
        for (exported_name, target_name, line) in exported_handlers {
            let method = match exported_name.as_str() {
                "load" => "GET",
                "actions" => "POST",
                other if SVELTEKIT_HTTP_VERBS.contains(&other) => {
                    if other == "fallback" { "ANY" } else { other }
                }
                _ => continue,
            };
            push_route_node(
                rel_path,
                file_key,
                file_is_test,
                method,
                &route_path,
                line,
                Some(&target_name),
                nodes,
                refs,
            );
        }
    }
}

fn extract_nextjs_routes(
    rel_path: &str,
    content: &str,
    file_is_test: bool,
    file_key: &str,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let base = rel_path.rsplit('/').next().unwrap_or(rel_path);
    if matches!(base, "route.ts" | "route.js" | "route.mts" | "route.mjs") {
        if let Some(route_path) = file_path_to_nextjs_app_route(rel_path) {
            let exported_handlers = collect_js_exported_handlers(content, nodes);
            for (exported_name, target_name, line) in exported_handlers {
                if !NEXTJS_HTTP_VERBS.contains(&exported_name.as_str()) {
                    continue;
                }
                push_route_node(
                    rel_path,
                    file_key,
                    file_is_test,
                    &exported_name,
                    &route_path,
                    line,
                    Some(&target_name),
                    nodes,
                    refs,
                );
            }
        }
        return;
    }

    if let Some(route_path) = file_path_to_nextjs_pages_api_route(rel_path) {
        let handler = nodes
            .iter()
            .find(|n| {
                n.is_exported
                    && matches!(
                        n.kind,
                        NodeKind::Function | NodeKind::Constant | NodeKind::Variable
                    )
            })
            .map(|n| (n.name.clone(), n.span.start_line));
        let (target, line) = match handler {
            Some((name, ln)) => (Some(name), ln),
            None => (None, 1),
        };
        push_route_node(
            rel_path,
            file_key,
            file_is_test,
            "ANY",
            &route_path,
            line,
            target.as_deref(),
            nodes,
            refs,
        );
    }
}

/// Collect `(exported_name, local_target_name, 1-based line)` for exported JS/TS route handlers.
fn collect_js_exported_handlers(
    content: &str,
    nodes: &[ExtractedNode],
) -> Vec<(String, String, u32)> {
    let mut out: Vec<(String, String, u32)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    // 1. Prefer AST-extracted exported nodes so exact spans and local symbol names match.
    for n in nodes {
        if !n.is_exported {
            continue;
        }
        if matches!(
            n.name.as_str(),
            "GET"
                | "POST"
                | "PUT"
                | "PATCH"
                | "DELETE"
                | "HEAD"
                | "OPTIONS"
                | "fallback"
                | "load"
                | "actions"
        ) && seen.insert(n.name.clone())
        {
            out.push((n.name.clone(), n.name.clone(), n.span.start_line));
        }
    }

    // 2. Supplement with comment-stripped export declarations and `export { handler as POST }`.
    let clean = strip_js_comments_preserving_lines(content);
    for caps in RE_JS_EXPORT_DECL.captures_iter(&clean) {
        let name = caps[1].to_owned();
        if seen.insert(name.clone()) {
            let line = line_at_offset(&clean, caps.get(0).map_or(0, |m| m.start()));
            out.push((name.clone(), name, line));
        }
    }

    for caps in RE_JS_EXPORT_LIST.captures_iter(&clean) {
        let list_start = caps.get(0).map_or(0, |m| m.start());
        let line = line_at_offset(&clean, list_start);
        for part in caps[1].split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() || trimmed.starts_with("type ") {
                continue;
            }
            let (local_name, exported_name) = if let Some((lhs, rhs)) = trimmed.split_once(" as ") {
                (lhs.trim(), rhs.trim())
            } else {
                (trimmed, trimmed)
            };
            if matches!(
                exported_name,
                "GET"
                    | "POST"
                    | "PUT"
                    | "PATCH"
                    | "DELETE"
                    | "HEAD"
                    | "OPTIONS"
                    | "fallback"
                    | "load"
                    | "actions"
            ) && seen.insert(exported_name.to_owned())
            {
                out.push((exported_name.to_owned(), local_name.to_owned(), line));
            }
        }
    }

    out.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)));
    out
}

fn extract_python_decorator_routes(
    rel_path: &str,
    content: &str,
    file_is_test: bool,
    file_key: &str,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    // Fast bailout if the file has no `@...(` decorator at all.
    if !content.contains('@') {
        return;
    }

    let has_web_hint = content.contains("fastapi")
        || content.contains("FastAPI")
        || content.contains("APIRouter")
        || content.contains("starlette")
        || content.contains("flask")
        || content.contains("Flask")
        || content.contains("Blueprint");

    // 1. Collect same-file router prefixes (`router = APIRouter(prefix="/v1")`) and string constants.
    let mut router_prefixes: HashMap<String, String> = HashMap::new();
    for caps in RE_PY_ROUTER_PREFIX.captures_iter(content) {
        let var_name = caps[1].to_owned();
        if let Some(pc) = RE_PY_PREFIX_KW.captures(&caps[2]) {
            router_prefixes.insert(var_name, pc[1].to_owned());
        }
    }

    let mut local_consts: HashMap<String, String> = HashMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(caps) = RE_PY_CONST_STR.captures(trimmed) {
            local_consts
                .entry(caps[1].to_owned())
                .or_insert_with(|| caps[2].to_owned());
        }
    }

    // 2. Scan lines for `@<receiver>.(get|post|put|patch|delete|head|options|route|api_route)(...)`,
    //    joining multi-line decorator calls up to balanced `)`.
    let lines: Vec<&str> = content.lines().collect();
    let mut seen: HashSet<(u32, String, String)> = HashSet::new();

    for (idx, &raw_line) in lines.iter().enumerate() {
        let Some(caps) = RE_PY_DECORATOR_HEAD.captures(raw_line) else {
            continue;
        };
        let receiver = &caps[1];
        let verb_raw = &caps[2];
        let dec_line = u32::try_from(idx + 1).unwrap_or(u32::MAX);

        // Gather balanced argument text across up to 16 lines.
        let open_pos = caps.get(0).map_or(raw_line.len(), |m| m.end());
        let args_blob = collect_py_balanced_args(&lines, idx, open_pos);
        if args_blob.is_empty() {
            continue;
        }

        let raw_path = if let Some(lit) = RE_PY_FIRST_LITERAL_ARG.captures(&args_blob) {
            let val = lit
                .get(1)
                .or_else(|| lit.get(2))
                .map_or("", |m| m.as_str())
                .trim();
            if val.is_empty() {
                "/".to_owned()
            } else if val.starts_with('/') {
                val.to_owned()
            } else {
                // Non-slash string literal (e.g. `dict.get("key")`) is only a route for `.route`/
                // `.api_route` or when a router prefix is declared.
                if matches!(verb_raw, "route" | "api_route") || router_prefixes.contains_key(receiver) {
                    format!("/{val}")
                } else {
                    continue;
                }
            }
        } else if let Some(id_cap) = RE_PY_FIRST_IDENT_ARG.captures(&args_blob) {
            let ident = &id_cap[1];
            if matches!(ident, "True" | "False" | "None") {
                continue;
            }
            if !has_web_hint && !is_router_like_receiver(receiver) {
                continue;
            }
            if let Some(resolved) = local_consts.get(ident) {
                if resolved.is_empty() {
                    "/".to_owned()
                } else {
                    resolved.clone()
                }
            } else {
                ident.to_owned()
            }
        } else {
            continue;
        };

        let display_path = if let Some(prefix) = router_prefixes.get(receiver)
            && !prefix.is_empty()
            && raw_path.starts_with('/')
        {
            join_route_prefix(prefix, &raw_path)
        } else {
            raw_path
        };

        let methods: Vec<String> = if matches!(verb_raw, "route" | "api_route") {
            if let Some(mc) = RE_PY_METHODS_KW.captures(&args_blob) {
                let parsed: Vec<String> = RE_QUOTED_WORD
                    .captures_iter(&mc[1])
                    .map(|c| c[1].to_ascii_uppercase())
                    .collect();
                if parsed.is_empty() {
                    vec!["GET".to_owned()]
                } else {
                    parsed
                }
            } else {
                vec!["GET".to_owned()]
            }
        } else {
            vec![verb_raw.to_ascii_uppercase()]
        };

        let handler = next_python_handler(nodes, dec_line);

        for method in methods {
            if !seen.insert((dec_line, method.clone(), display_path.clone())) {
                continue;
            }
            push_route_node(
                rel_path,
                file_key,
                file_is_test,
                &method,
                &display_path,
                dec_line,
                handler.as_deref(),
                nodes,
                refs,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn push_route_node(
    rel_path: &str,
    file_key: &str,
    file_is_test: bool,
    method: &str,
    route_path: &str,
    line: u32,
    handler_target: Option<&str>,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let route_name = format!("{method} {route_path}");
    let qualified_name = format!("{rel_path}::route:{route_name}");
    let local_key = format!("route:{rel_path}:{method}:{route_path}:{line}");

    nodes.push(ExtractedNode {
        local_key: local_key.clone(),
        kind: NodeKind::Route,
        name: route_name.clone(),
        qualified_name,
        signature: Some(route_name),
        docstring: None,
        span: Span::new(line, line, 0, 0),
        arity: 0,
        is_exported: true,
        is_test: file_is_test,
        parent_key: Some(file_key.to_owned()),
        decorators: Vec::new(),
        metadata_json: None,
    });

    if let Some(target) = handler_target
        && !target.is_empty()
    {
        refs.push(ExtractedRef {
            from_key: local_key,
            target_name: target.to_owned(),
            receiver: None,
            edge_kind: EdgeKind::Calls,
            line,
            col: 0,
            flags: EdgeFlags::SYNTHESIZED,
        });
    }
}

fn is_router_like_receiver(receiver: &str) -> bool {
    let lower = receiver.to_ascii_lowercase();
    matches!(lower.as_str(), "app" | "router" | "bp" | "blueprint" | "api")
        || lower.ends_with("_router")
        || lower.ends_with("_bp")
        || lower.ends_with("_blueprint")
        || lower.ends_with("_app")
        || lower.ends_with("_api")
}

fn next_python_handler(nodes: &[ExtractedNode], dec_line: u32) -> Option<String> {
    nodes
        .iter()
        .filter(|n| {
            matches!(n.kind, NodeKind::Function | NodeKind::Method)
                && n.span.start_line >= dec_line
                && n.span.start_line <= dec_line.saturating_add(25)
        })
        .min_by_key(|n| n.span.start_line)
        .map(|n| n.name.clone())
}

fn collect_py_balanced_args(lines: &[&str], start_idx: usize, start_col: usize) -> String {
    let mut out = String::new();
    let mut depth: i32 = 1;
    let mut in_quote: Option<u8> = None;

    for (offset, &line) in lines.iter().enumerate().skip(start_idx).take(16) {
        let slice = if offset == start_idx {
            &line[start_col.min(line.len())..]
        } else {
            out.push(' ');
            line
        };
        let bytes = slice.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = in_quote {
                out.push(b as char);
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    out.push(bytes[i] as char);
                } else if b == q {
                    in_quote = None;
                }
            } else {
                match b {
                    b'#' => break,
                    b'\'' | b'"' => {
                        in_quote = Some(b);
                        out.push(b as char);
                    }
                    b'(' => {
                        depth += 1;
                        out.push('(');
                    }
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            return out;
                        }
                        out.push(')');
                    }
                    _ => {
                        if b.is_ascii() {
                            out.push(b as char);
                        } else if let Some(ch) = slice[i..].chars().next() {
                            out.push(ch);
                            i += ch.len_utf8();
                            continue;
                        }
                    }
                }
            }
            i += 1;
        }
        if out.len() > 1024 {
            break;
        }
    }
    out
}

fn join_route_prefix(prefix: &str, path: &str) -> String {
    let a = prefix.trim().trim_end_matches('/');
    let b = path.trim().trim_start_matches('/');
    if a.is_empty() {
        if b.is_empty() {
            "/".to_owned()
        } else {
            format!("/{b}")
        }
    } else if b.is_empty() {
        if a.starts_with('/') {
            a.to_owned()
        } else {
            format!("/{a}")
        }
    } else if a.starts_with('/') {
        format!("{a}/{b}")
    } else {
        format!("/{a}/{b}")
    }
}

/// Strip `//` and `/* */` comments from JS/TS source while keeping line numbers identical.
fn strip_js_comments_preserving_lines(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut in_quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(b as char);
                i += 1;
                out.push(bytes[i] as char);
                i += 1;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            if b.is_ascii() {
                out.push(b as char);
                i += 1;
            } else if let Some(ch) = src[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                i += 1;
            }
            continue;
        }

        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    i += 2;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if matches!(b, b'\'' | b'"' | b'`') {
            in_quote = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }

        if b.is_ascii() {
            out.push(b as char);
            i += 1;
        } else if let Some(ch) = src[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }
    out
}

fn line_at_offset(src: &str, byte_offset: usize) -> u32 {
    let clamped = byte_offset.min(src.len());
    let newlines = src.as_bytes()[..clamped]
        .iter()
        .filter(|&&b| b == b'\n')
        .count();
    u32::try_from(newlines + 1).unwrap_or(u32::MAX)
}
