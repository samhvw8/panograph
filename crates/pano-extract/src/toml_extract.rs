//! Pure-Rust, line-aware TOML extractor with dedicated `mise.toml` task/env/tool support.
//!
//! Security invariant: values for `[env]` entries in `mise.toml` (via `EnvKeyOnly::strict_key`)
//! and secret-like keys in general `.toml` files (`*TOKEN*`, `*KEY*`, `*SECRET*`, `*PASSWORD*`,
//! `*PASS*`, `*AUTH*`, `*CREDENTIAL*`, `*PRIVATE*`) are **never** stored in node signatures.

use pano_contracts::{EnvAccessRole, FileFacts};
use pano_core::{EdgeFlags, EdgeKind, FileId, NodeKind, Span};

use crate::ids::{NodeIdAllocator, file_node_id};
use crate::{ExtractedFile, ExtractedNode, ExtractedRef};

/// Returns `true` for `mise` configuration files (`mise.toml`, `.mise.toml`,
/// `mise.local.toml`, `.mise.local.toml`, `(mise|.mise).*.toml`, `mise/config.toml`,
/// `.mise/config.toml`).
#[must_use]
pub fn is_mise_toml_path(rel_path: &str) -> bool {
    let lower = rel_path.replace('\\', "/").to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(lower.as_str());
    if base == "mise.toml"
        || base == ".mise.toml"
        || (base.starts_with("mise.") && base.ends_with(".toml"))
        || (base.starts_with(".mise.") && base.ends_with(".toml"))
    {
        return true;
    }
    lower == "mise/config.toml"
        || lower == ".mise/config.toml"
        || lower.ends_with("/mise/config.toml")
        || lower.ends_with("/.mise/config.toml")
}

fn is_secret_like_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "PASS",
        "AUTH",
        "CREDENTIAL",
        "PRIVATE",
        "API_KEY",
        "ACCESS_KEY",
        "KEY",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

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

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && in_double {
            i += 2;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'"' && !in_single {
            in_double = !in_double;
        } else if b == b'#' && !in_single && !in_double {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn unquote_toml_key(raw: &str) -> String {
    raw.trim()
        .trim_matches('"')
        .trim_matches('\'')
        .to_owned()
}

fn parse_string_list(raw: &str) -> Vec<String> {
    let inner = raw
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    inner
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_matches('"').trim_matches('\'').to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

fn extract_referenced_paths(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_tok in cmd.split_whitespace() {
        let tok = raw_tok
            .trim_matches(|c: char| matches!(c, '"' | '\'' | ';' | '(' | ')' | ',' | '[' | ']'));
        let has_ext = tok.ends_with(".sh")
            || tok.ends_with(".bash")
            || tok.ends_with(".zsh")
            || tok.ends_with(".spock")
            || tok.ends_with(".tla")
            || tok.ends_with(".lean")
            || tok.ends_with(".py")
            || tok.ends_with(".mjs")
            || tok.ends_with(".js")
            || tok.ends_with(".ts");
        if has_ext && !tok.contains('$') && !tok.starts_with("http") && !tok.contains('*') {
            out.push(tok.to_owned());
        }
    }
    out
}

fn truncate_sig(s: &str, max_len: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= max_len {
        return trimmed.to_owned();
    }
    let prefix: String = trimmed.chars().take(max_len).collect();
    format!("{prefix}...")
}

pub(crate) fn extract_toml(rel_path: &str, text: &str, content_hash: [u8; 32]) -> ExtractedFile {
    let line_count = u32::try_from(text.lines().count().max(1)).unwrap_or(u32::MAX);
    let file_key = file_node_id(rel_path);
    let is_mise = is_mise_toml_path(rel_path);

    let mut warnings = Vec::new();
    let parsed_doc = match toml::from_str::<toml::Value>(text) {
        Ok(val) => Some(val),
        Err(err) => {
            warnings.push(format!("invalid TOML in '{rel_path}': {err}"));
            None
        }
    };

    let mut ids = NodeIdAllocator::default();
    let mut nodes = vec![make_file_node(rel_path, line_count)];
    let mut refs = Vec::new();
    let mut facts = FileFacts::new(FileId::INVALID, rel_path, "toml");

    if parsed_doc.is_none() {
        return ExtractedFile {
            rel_path: rel_path.to_owned(),
            language: "toml".to_owned(),
            content_hash,
            nodes,
            refs,
            file_facts: facts,
            warnings,
        };
    }

    let mut current_section: Option<String> = None;
    let mut current_section_key: Option<String> = None;
    let mut in_multiline: Option<&'static str> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);

        if let Some(delim) = in_multiline {
            if raw_line.contains(delim) {
                in_multiline = None;
            }
            continue;
        }

        let code = strip_toml_comment(raw_line);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Section header `[section]` or `[[array]]`.
        if let Some(sec_raw) = trimmed
            .strip_prefix("[[")
            .and_then(|s| s.strip_suffix("]]"))
            .or_else(|| trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')))
        {
            let sec = sec_raw.trim().to_owned();
            if is_mise && let Some(task_name) = sec.strip_prefix("tasks.") {
                let task_name = unquote_toml_key(task_name);
                let qname = format!("tasks.{task_name}");
                let tkey = ids.generate(rel_path, "function", &qname, line_no, 0);
                nodes.push(ExtractedNode {
                    local_key: tkey.clone(),
                    kind: NodeKind::Function,
                    name: task_name,
                    qualified_name: qname,
                    signature: None,
                    docstring: None,
                    span: Span::new(line_no, line_no, 0, 0),
                    arity: 0,
                    is_exported: true,
                    is_test: false,
                    validated_must: false,
                    validated_may: false,
                    macro_heavy: false,
                    parent_key: Some(file_key.clone()),
                    decorators: vec!["mise_task".to_owned()],
                    metadata_json: None,
                });
                current_section = Some(sec);
                current_section_key = Some(tkey);
                continue;
            }

            let skey = ids.generate(rel_path, "module", &sec, line_no, 0);
            nodes.push(ExtractedNode {
                local_key: skey.clone(),
                kind: NodeKind::Module,
                name: sec.clone(),
                qualified_name: sec.clone(),
                signature: Some(format!("[{sec}]")),
                docstring: None,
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
            current_section = Some(sec);
            current_section_key = Some(skey);
            continue;
        }

        // Key-value assignment.
        let Some((lhs, rhs)) = trimmed.split_once('=') else {
            continue;
        };
        let key = unquote_toml_key(lhs);
        let val = rhs.trim();
        if val.starts_with("\"\"\"") && val.matches("\"\"\"").count() == 1 {
            in_multiline = Some("\"\"\"");
        } else if val.starts_with("'''") && val.matches("'''").count() == 1 {
            in_multiline = Some("'''");
        }
        if key.is_empty() {
            continue;
        }

        if is_mise {
            match current_section.as_deref() {
                Some("tasks") => {
                    let qname = format!("tasks.{key}");
                    let tkey = ids.generate(rel_path, "function", &qname, line_no, 0);
                    let sig = if is_secret_like_key(&key) {
                        None
                    } else {
                        Some(truncate_sig(val, 120))
                    };
                    nodes.push(ExtractedNode {
                        local_key: tkey.clone(),
                        kind: NodeKind::Function,
                        name: key,
                        qualified_name: qname,
                        signature: sig,
                        docstring: None,
                        span: Span::new(line_no, line_no, 0, 0),
                        arity: 0,
                        is_exported: true,
                        is_test: false,
                        validated_must: false,
                        validated_may: false,
                        macro_heavy: false,
                        parent_key: Some(file_key.clone()),
                        decorators: vec!["mise_task".to_owned()],
                        metadata_json: None,
                    });
                    for path_ref in extract_referenced_paths(val) {
                        refs.push(ExtractedRef {
                            from_key: tkey.clone(),
                            target_name: path_ref,
                            receiver: None,
                            edge_kind: EdgeKind::References,
                            line: line_no,
                            col: 0,
                            flags: EdgeFlags::empty(),
                        });
                    }
                    continue;
                }
                Some(sec) if sec.starts_with("tasks.") => {
                    if let Some(ref tkey) = current_section_key {
                        if key == "depends" || key == "depends_post" {
                            for dep in parse_string_list(val) {
                                refs.push(ExtractedRef {
                                    from_key: tkey.clone(),
                                    target_name: dep,
                                    receiver: None,
                                    edge_kind: EdgeKind::Calls,
                                    line: line_no,
                                    col: 0,
                                    flags: EdgeFlags::empty(),
                                });
                            }
                        } else if key == "run" {
                            for path_ref in extract_referenced_paths(val) {
                                refs.push(ExtractedRef {
                                    from_key: tkey.clone(),
                                    target_name: path_ref,
                                    receiver: None,
                                    edge_kind: EdgeKind::References,
                                    line: line_no,
                                    col: 0,
                                    flags: EdgeFlags::empty(),
                                });
                            }
                        } else if key == "description"
                            && let Some(node) = nodes.iter_mut().find(|n| n.local_key == *tkey)
                        {
                            node.docstring =
                                Some(val.trim_matches('"').trim_matches('\'').to_owned());
                        }
                    }
                    continue;
                }
                Some("env") => {
                    // Key name ONLY — NEVER store env values!
                    let qname = format!("env.{key}");
                    let ekey = ids.generate(rel_path, "constant", &qname, line_no, 0);
                    nodes.push(ExtractedNode {
                        local_key: ekey,
                        kind: NodeKind::Constant,
                        name: key.clone(),
                        qualified_name: qname,
                        signature: None,
                        docstring: None,
                        span: Span::new(line_no, line_no, 0, 0),
                        arity: 0,
                        is_exported: true,
                        is_test: false,
                        validated_must: false,
                        validated_may: false,
                        macro_heavy: false,
                        parent_key: Some(file_key.clone()),
                        decorators: vec!["mise_env".to_owned()],
                        metadata_json: None,
                    });
                    let _ = facts.push_env_key(&key, EnvAccessRole::Define, line_no, None);
                    continue;
                }
                Some("tools") => {
                    let qname = format!("tools.{key}");
                    let tkey = ids.generate(rel_path, "constant", &qname, line_no, 0);
                    nodes.push(ExtractedNode {
                        local_key: tkey,
                        kind: NodeKind::Constant,
                        name: key,
                        qualified_name: qname,
                        signature: Some(truncate_sig(val, 80)),
                        docstring: None,
                        span: Span::new(line_no, line_no, 0, 0),
                        arity: 0,
                        is_exported: true,
                        is_test: false,
                        validated_must: false,
                        validated_may: false,
                        macro_heavy: false,
                        parent_key: Some(file_key.clone()),
                        decorators: vec!["mise_tool".to_owned()],
                        metadata_json: None,
                    });
                    continue;
                }
                _ => {}
            }
        }

        // General `.toml` property (never expose secret-like values).
        let qname = current_section
            .as_deref()
            .map_or_else(|| key.clone(), |s| format!("{s}.{key}"));
        let pkey = ids.generate(rel_path, "property", &qname, line_no, 0);
        let sig = if is_secret_like_key(&key) {
            None
        } else {
            Some(truncate_sig(val, 80))
        };
        nodes.push(ExtractedNode {
            local_key: pkey,
            kind: NodeKind::Property,
            name: key,
            qualified_name: qname,
            signature: sig,
            docstring: None,
            span: Span::new(line_no, line_no, 0, 0),
            arity: 0,
            is_exported: true,
            is_test: false,
            validated_must: false,
            validated_may: false,
            macro_heavy: false,
            parent_key: current_section_key.clone().or_else(|| Some(file_key.clone())),
            decorators: Vec::new(),
            metadata_json: None,
        });
    }

    ExtractedFile {
        rel_path: rel_path.to_owned(),
        language: "toml".to_owned(),
        content_hash,
        nodes,
        refs,
        file_facts: facts,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn mise_path_matcher_and_extractor_strip_secrets() {
        assert!(is_mise_toml_path("mise.toml"));
        assert!(is_mise_toml_path("apps/web/.mise.toml"));
        assert!(is_mise_toml_path("mise.local.toml"));
        assert!(is_mise_toml_path(".mise/config.toml"));
        assert!(!is_mise_toml_path("Cargo.toml"));
        assert!(!is_mise_toml_path("pyproject.toml"));

        let mise_src = r#"
[tools]
rust = "1.100"

[env]
DEPLOY_TOKEN = "mise_secret_token_999"

[tasks]
build = "cargo build"

[tasks.verify]
description = "Run formal spec"
depends = ["build"]
run = "spock check formal/storage_concurrency.spock"
"#;
        let out = extract_toml("mise.toml", mise_src, [0; 32]);
        let serialized = serde_json::to_string(&out).unwrap();
        assert!(
            !serialized.contains("mise_secret_token_999"),
            "mise env secret value leaked!"
        );
        let names: HashSet<&str> = out.nodes.iter().map(|n| n.name.as_str()).collect();
        assert!(names.contains("build"));
        assert!(names.contains("verify"));
        assert!(names.contains("DEPLOY_TOKEN"));
        assert!(names.contains("rust"));
        assert!(
            out.refs
                .iter()
                .any(|r| r.target_name == "build" && r.edge_kind == EdgeKind::Calls)
        );
        assert!(
            out.refs
                .iter()
                .any(|r| r.target_name == "formal/storage_concurrency.spock"
                    && r.edge_kind == EdgeKind::References)
        );

        let general = extract_toml(
            "Cargo.toml",
            "[package]\nname = \"demo\"\nAPI_KEY = \"general_secret_777\"\n",
            [0; 32],
        );
        let g_ser = serde_json::to_string(&general).unwrap();
        assert!(!g_ser.contains("general_secret_777"));
        assert!(general.nodes.iter().any(|n| n.name == "name"));

        let bad = extract_toml("broken.toml", "[unclosed", [0; 32]);
        assert!(!bad.warnings.is_empty());
        assert_eq!(bad.nodes.len(), 1);
    }
}
