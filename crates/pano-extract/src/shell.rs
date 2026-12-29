//! Pure-Rust, comment/quote/heredoc-aware extractor for shell scripts (`.sh`, `.bash`, `.zsh`).
//!
//! Security invariant: `export KEY=value` and `readonly KEY=value` emit **only** key names
//! via `FileFacts::push_env_key` (`EnvKeyOnly::strict_key`) — secret values are **never** stored.

use std::collections::HashSet;

use pano_contracts::{EnvAccessRole, FileFacts, ImportFact};
use pano_core::{EdgeFlags, EdgeKind, FileId, NodeKind, Span};

use crate::ids::{NodeIdAllocator, file_node_id};
use crate::{ExtractedFile, ExtractedNode, ExtractedRef};

fn make_file_node(rel_path: &str, line_count: u32) -> ExtractedNode {
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    ExtractedNode {
        local_key: file_node_id(rel_path),
        kind: NodeKind::File,
        name: file_name.to_owned(),
        qualified_name: rel_path.to_owned(),
        signature: None,
        docstring: None,
        span: Span::new(1, line_count.max(1), 0, 0),
        arity: 0,
        is_exported: false,
        is_test: false,
        validated_must: false,
        validated_may: false,
        macro_heavy: false,
        parent_key: None,
        decorators: Vec::new(),
        metadata_json: None,
    }
}

fn is_shell_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn parse_heredoc_delim(line: &str) -> Option<(String, bool)> {
    // Detect `<<EOF`, `<<-EOF`, `<<'EOF'`, `<<"EOF"` outside comments.
    let code = strip_inline_comment(line);
    let mut rest = code;
    while let Some(pos) = rest.find("<<") {
        let after = &rest[pos + 2..];
        if let Some(stripped) = after.strip_prefix('<') {
            rest = stripped;
            continue;
        }
        let (strip_tabs, after) = match after.strip_prefix('-') {
            Some(a) => (true, a),
            None => (false, after),
        };
        let after = after.trim_start();
        if after.is_empty() {
            return None;
        }
        let delim = if let Some(q) = after.strip_prefix('\'') {
            q.split('\'').next()?.to_owned()
        } else if let Some(q) = after.strip_prefix('"') {
            q.split('"').next()?.to_owned()
        } else {
            after
                .split(|c: char| c.is_whitespace() || c == ';' || c == '|' || c == '&' || c == ')')
                .next()?
                .to_owned()
        };
        if !delim.is_empty() && delim.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            return Some((delim, strip_tabs));
        }
        rest = after;
    }
    None
}

fn strip_inline_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && !in_single {
            i += 2;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'"' && !in_single {
            in_double = !in_double;
        } else if b == b'#'
            && !in_single
            && !in_double
            && (i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b';')
        {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn parse_func_header(trimmed: &str) -> Option<(String, bool)> {
    // Matches `foo() {`, `foo () {`, `function foo {`, `function foo() {`
    let has_brace = trimmed.ends_with('{');
    let body = trimmed.strip_suffix('{').unwrap_or(trimmed).trim();
    if let Some(rest) = body.strip_prefix("function ") {
        let name = rest.trim().trim_end_matches("()").trim();
        if is_shell_ident(name) && (has_brace || rest.trim().ends_with("()") || !rest.contains(' ')) {
            return Some((name.to_owned(), has_brace));
        }
    }
    if let Some((name, after)) = body.split_once("()")
        && after.trim().is_empty()
        && is_shell_ident(name.trim())
    {
        return Some((name.trim().to_owned(), has_brace));
    }
    None
}

fn capture_shell_doc(lines: &[&str], idx: usize) -> Option<String> {
    let mut start = idx;
    let mut doc_lines = Vec::new();
    while start > 0 {
        let t = lines[start - 1].trim();
        if let Some(comment) = t.strip_prefix('#') {
            if comment.starts_with('!') {
                break;
            }
            doc_lines.push(comment.trim().to_owned());
            start -= 1;
        } else {
            break;
        }
    }
    if doc_lines.is_empty() {
        None
    } else {
        doc_lines.reverse();
        Some(doc_lines.join("\n"))
    }
}

fn unquote_word(s: &str) -> &str {
    s.trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim()
}

fn is_script_path_token(tok: &str) -> bool {
    let t = unquote_word(tok);
    (t.starts_with("./") || t.starts_with("../") || t.contains('/'))
        && (t.ends_with(".sh")
            || t.ends_with(".bash")
            || t.ends_with(".zsh")
            || t.ends_with(".py")
            || t.ends_with(".mjs")
            || t.ends_with(".js"))
        && !t.contains('$')
}

pub(crate) fn extract_shell(rel_path: &str, text: &str, content_hash: [u8; 32]) -> ExtractedFile {
    let lines: Vec<&str> = text.lines().collect();
    let line_count = u32::try_from(lines.len().max(1)).unwrap_or(u32::MAX);
    let file_key = file_node_id(rel_path);

    let mut ids = NodeIdAllocator::default();
    let mut nodes = vec![make_file_node(rel_path, line_count)];
    let mut refs = Vec::new();
    let mut facts = FileFacts::new(FileId::INVALID, rel_path, "shell");

    // Pass 1: identify functions, `source`/`.`, `export`/`readonly` keys, and script path calls
    // while strictly skipping heredoc bodies.
    let mut heredoc: Option<(String, bool)> = None;
    let mut active_func: Option<(String, String, usize, i32)> = None;
    let mut defined_funcs: HashSet<String> = HashSet::new();
    let mut func_spans: Vec<(String, usize, usize)> = Vec::new();

    for (idx, &raw_line) in lines.iter().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        if let Some((ref delim, strip_tabs)) = heredoc {
            let candidate = if strip_tabs {
                raw_line.trim_start_matches('\t')
            } else {
                raw_line
            };
            if candidate == delim {
                heredoc = None;
            }
            continue;
        }

        let code = strip_inline_comment(raw_line);
        let trimmed = code.trim();
        if let Some(hd) = parse_heredoc_delim(raw_line) {
            heredoc = Some(hd);
        }
        if trimmed.is_empty() {
            continue;
        }

        let current_scope_key = active_func
            .as_ref()
            .map_or_else(|| file_key.clone(), |(k, _, _, _)| k.clone());
        let current_scope_name = active_func.as_ref().map(|(_, n, _, _)| n.clone());

        // Function definition start (only top-level when not inside a function).
        if active_func.is_none()
            && let Some((name, opened)) = parse_func_header(trimmed)
        {
            let key = ids.generate(rel_path, "function", &name, line_no, 0);
            let doc = capture_shell_doc(&lines, idx);
            nodes.push(ExtractedNode {
                local_key: key.clone(),
                kind: NodeKind::Function,
                name: name.clone(),
                qualified_name: name.clone(),
                signature: Some(format!("{name}()")),
                docstring: doc,
                span: Span::new(line_no, line_no, 0, 0),
                arity: 0,
                is_exported: true,
                is_test: false,
                validated_must: false,
                validated_may: false,
                macro_heavy: false,
                parent_key: Some(file_key.clone()),
                decorators: Vec::new(),
                metadata_json: None,
            });
            defined_funcs.insert(name.clone());
            let mut depth = 0i32;
            if opened {
                depth += 1;
            }
            // Handle single-line `foo() { echo hi; }`
            if opened && trimmed.contains('}') {
                for ch in trimmed.chars() {
                    if ch == '}' {
                        depth -= 1;
                    }
                }
                if depth <= 0 {
                    func_spans.push((key, idx, idx));
                    continue;
                }
            }
            active_func = Some((key, name, idx, depth));
            continue;
        }

        // Track brace depth inside an active function.
        if let Some((ref fkey, _, start_idx, ref mut depth)) = active_func {
            for ch in trimmed.chars() {
                if ch == '{' {
                    *depth += 1;
                } else if ch == '}' {
                    *depth -= 1;
                }
            }
            if *depth <= 0 {
                let end_line = u32::try_from(idx + 1).unwrap_or(u32::MAX);
                if let Some(node) = nodes.iter_mut().find(|n| n.local_key == *fkey) {
                    node.span.end_line = end_line;
                }
                func_spans.push((fkey.clone(), start_idx, idx));
                active_func = None;
            }
        }

        // `source <path>` / `. <path>`
        let source_arg = trimmed
            .strip_prefix("source ")
            .or_else(|| trimmed.strip_prefix(". "))
            .map(|r| r.split_whitespace().next().unwrap_or(""));
        if let Some(arg) = source_arg {
            let mod_path = unquote_word(arg);
            if !mod_path.is_empty() && !mod_path.starts_with('$') {
                facts.imports.push(ImportFact {
                    module_path: mod_path.to_owned(),
                    imported_names: Vec::new(),
                    alias: None,
                    is_default: true,
                    line: line_no,
                });
                refs.push(ExtractedRef {
                    from_key: current_scope_key.clone(),
                    target_name: mod_path.to_owned(),
                    receiver: None,
                    edge_kind: EdgeKind::Imports,
                    line: line_no,
                    col: 0,
                    flags: EdgeFlags::empty(),
                });
            }
            continue;
        }

        // `export KEY=...` / `readonly KEY=...` (KEY name ONLY — NEVER values!)
        let env_rest = trimmed
            .strip_prefix("export ")
            .or_else(|| trimmed.strip_prefix("readonly "));
        if let Some(rest) = env_rest {
            let rest = rest.trim_start_matches("-p ").trim();
            let raw_key = rest.split('=').next().unwrap_or("").trim();
            let raw_key = raw_key.split_whitespace().next().unwrap_or("");
            if !raw_key.is_empty()
                && raw_key
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && raw_key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                let key_id = ids.generate(rel_path, "constant", raw_key, line_no, 0);
                nodes.push(ExtractedNode {
                    local_key: key_id,
                    kind: NodeKind::Constant,
                    name: raw_key.to_owned(),
                    qualified_name: raw_key.to_owned(),
                    signature: None,
                    docstring: None,
                    span: Span::new(line_no, line_no, 0, 0),
                    arity: 0,
                    is_exported: trimmed.starts_with("export "),
                    is_test: false,
                    validated_must: false,
                    validated_may: false,
                    macro_heavy: false,
                    parent_key: Some(file_key.clone()),
                    decorators: Vec::new(),
                    metadata_json: None,
                });
                let _ = facts.push_env_key(
                    raw_key,
                    EnvAccessRole::Define,
                    line_no,
                    current_scope_name,
                );
            }
            continue;
        }

        // Invoked relative script paths (`./helper.sh`, `scripts/build.sh`).
        for tok in trimmed.split_whitespace() {
            if is_script_path_token(tok) {
                refs.push(ExtractedRef {
                    from_key: current_scope_key.clone(),
                    target_name: unquote_word(tok).to_owned(),
                    receiver: None,
                    edge_kind: EdgeKind::Calls,
                    line: line_no,
                    col: 0,
                    flags: EdgeFlags::empty(),
                });
            }
        }
    }

    // Close unclosed function at EOF gracefully.
    if let Some((fkey, _, start_idx, _)) = active_func {
        if let Some(node) = nodes.iter_mut().find(|n| n.local_key == fkey) {
            node.span.end_line = line_count;
        }
        func_spans.push((fkey, start_idx, lines.len().saturating_sub(1)));
    }

    // Pass 2: intra-file calls to defined shell functions (skipping heredoc bodies).
    if !defined_funcs.is_empty() {
        let mut heredoc: Option<(String, bool)> = None;
        for (idx, &raw_line) in lines.iter().enumerate() {
            if let Some((ref delim, strip_tabs)) = heredoc {
                let candidate = if strip_tabs {
                    raw_line.trim_start_matches('\t')
                } else {
                    raw_line
                };
                if candidate == delim {
                    heredoc = None;
                }
                continue;
            }
            if let Some(hd) = parse_heredoc_delim(raw_line) {
                heredoc = Some(hd);
            }
            let code = strip_inline_comment(raw_line);
            let trimmed = code.trim();
            if trimmed.is_empty() || parse_func_header(trimmed).is_some() {
                continue;
            }
            let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            let caller_key = func_spans
                .iter()
                .find(|(_, s, e)| idx >= *s && idx <= *e)
                .map_or_else(|| file_key.clone(), |(k, _, _)| k.clone());
            let caller_name = nodes
                .iter()
                .find(|n| n.local_key == caller_key)
                .map(|n| n.name.as_str())
                .unwrap_or("");
            for seg in trimmed.split([';', '|', '&']) {
                let tok = seg.split_whitespace().next().unwrap_or("");
                if defined_funcs.contains(tok) && tok != caller_name {
                    refs.push(ExtractedRef {
                        from_key: caller_key.clone(),
                        target_name: tok.to_owned(),
                        receiver: None,
                        edge_kind: EdgeKind::Calls,
                        line: line_no,
                        col: 0,
                        flags: EdgeFlags::empty(),
                    });
                }
            }
        }
    }

    ExtractedFile {
        rel_path: rel_path.to_owned(),
        language: "shell".to_owned(),
        content_hash,
        nodes,
        refs,
        file_facts: facts,
        warnings: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_shell_functions_sources_env_keys_and_skips_heredocs_and_secrets() {
        let src = r#"#!/usr/bin/env bash
source ./lib/common.sh
export API_TOKEN="super_secret_value_12345"
readonly BUILD_MODE="release"

# Build the project.
build_all() {
  cat <<'EOF'
fake_func() {
  echo "not real"
}
export FAKE_ENV="nope"
EOF
  ./scripts/package.sh
  echo "ok"
}

function run_main {
  build_all
}
"#;
        let out = extract_shell("scripts/deploy.sh", src, [0; 32]);
        let serialized = serde_json::to_string(&out).unwrap();
        assert!(
            !serialized.contains("super_secret_value_12345"),
            "secret env value leaked into ExtractedFile!"
        );
        let names: HashSet<&str> = out.nodes.iter().map(|n| n.name.as_str()).collect();
        assert!(names.contains("build_all"));
        assert!(names.contains("run_main"));
        assert!(names.contains("API_TOKEN"));
        assert!(names.contains("BUILD_MODE"));
        assert!(!names.contains("fake_func"));
        assert!(!names.contains("FAKE_ENV"));
        assert!(
            out.file_facts
                .imports
                .iter()
                .any(|i| i.module_path == "./lib/common.sh")
        );
        assert!(
            out.refs
                .iter()
                .any(|r| r.target_name == "build_all" && r.edge_kind == EdgeKind::Calls)
        );
        assert!(
            out.refs
                .iter()
                .any(|r| r.target_name == "./scripts/package.sh" && r.edge_kind == EdgeKind::Calls)
        );
        let build = out.nodes.iter().find(|n| n.name == "build_all").unwrap();
        assert_eq!(build.docstring.as_deref(), Some("Build the project."));
    }
}
