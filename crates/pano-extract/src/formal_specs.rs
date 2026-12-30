//! Pure-Rust, comment- and string-aware extractors for formal specification languages:
//! TLA+ (`.tla`), Spock (`.spock`), and Lean 4 (`.lean`).
//!
//! Zero new C grammars and zero panics on malformed input.

use std::collections::HashSet;

use pano_contracts::{FileFacts, ImportFact};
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

fn is_ident_start(ch: char) -> bool {
    ch.is_ascii_alphabetic() || ch == '_'
}

fn is_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '\''
}

fn scan_idents(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if is_ident_start(ch) {
            let mut ident = String::new();
            ident.push(ch);
            while let Some(&next) = chars.peek() {
                if is_ident_char(next) {
                    ident.push(next);
                    chars.next();
                } else {
                    break;
                }
            }
            out.push(ident);
        }
    }
    out
}

fn scan_qualified_refs(text: &str) -> Vec<(Option<String>, String)> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if is_ident_start(ch) {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
            {
                i += 1;
            }
            let head = &text[start..i];
            if i + 1 < bytes.len() && bytes[i] == b':' && bytes[i + 1] == b':' {
                i += 2;
                let mstart = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                {
                    i += 1;
                }
                if i > mstart {
                    out.push((Some(head.to_owned()), text[mstart..i].to_owned()));
                    continue;
                }
            }
            out.push((None, head.to_owned()));
        } else {
            i += 1;
        }
    }
    out
}

// ============================================================================
// TLA+ (`.tla`)
// ============================================================================

const TLA_KEYWORDS: &[&str] = &[
    "ASSUME", "ASSUMPTION", "AXIOM", "BY", "CASE", "CHOOSE", "CONSTANT", "CONSTANTS",
    "COROLLARY", "DEF", "DEFINE", "DEFS", "DOMAIN", "ELSE", "ENABLED", "EXCEPT", "EXTENDS",
    "FALSE", "HAVE", "HIDE", "IF", "IN", "INSTANCE", "LAMBDA", "LEMMA", "LET", "LOCAL",
    "MODULE", "NEW", "OBVIOUS", "OMITTED", "ONLY", "OTHER", "PICK", "PROOF", "PROPOSITION",
    "PROVE", "QED", "RECURSIVE", "SF_", "STATE", "SUBSET", "SUFFICES", "TAKE", "TEMPORAL",
    "THEN", "THEOREM", "TRUE", "UNCHANGED", "UNION", "USE", "VARIABLE", "VARIABLES", "WF_",
    "WITH", "WITNESS", "BOOLEAN", "Nat", "Int", "Real", "STRING", "Seq", "Len", "Head", "Tail",
    "Append", "SubSeq", "Cardinality", "Print", "PrintT", "Assert", "ToString", "ENABLED",
];

fn strip_tla_comments_and_strings(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut block_depth = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(' ');
                out.push(' ');
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            out.push(if b == b'\n' { '\n' } else { ' ' });
            i += 1;
            continue;
        }
        if block_depth > 0 {
            if b == b'(' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                block_depth += 1;
                out.push(' ');
                out.push(' ');
                i += 2;
                continue;
            }
            if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b')' {
                block_depth -= 1;
                out.push(' ');
                out.push(' ');
                i += 2;
                continue;
            }
            out.push(if b == b'\n' { '\n' } else { ' ' });
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if b == b'(' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            block_depth = 1;
            out.push(' ');
            out.push(' ');
            i += 2;
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push(' ');
            i += 1;
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn is_tla_decl_start(trimmed: &str) -> bool {
    let first = trimmed.split_whitespace().next().unwrap_or("");
    if matches!(
        first,
        "CONSTANT"
            | "CONSTANTS"
            | "VARIABLE"
            | "VARIABLES"
            | "EXTENDS"
            | "INSTANCE"
            | "THEOREM"
            | "LEMMA"
            | "ASSUME"
            | "ASSUMPTION"
            | "AXIOM"
            | "LOCAL"
            | "RECURSIVE"
    ) || trimmed.starts_with("----")
        || trimmed.starts_with("====")
    {
        return true;
    }
    let body = trimmed.strip_prefix("LOCAL ").unwrap_or(trimmed);
    if let Some((lhs, _)) = body.split_once("==") {
        let lhs = lhs.trim();
        let name = lhs.split('(').next().unwrap_or("").trim();
        return !name.is_empty()
            && is_ident_start(name.chars().next().unwrap_or(' '))
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_');
    }
    false
}

pub(crate) fn extract_tla_fallback(
    rel_path: &str,
    text: &str,
    content_hash: [u8; 32],
) -> ExtractedFile {
    let line_count = u32::try_from(text.lines().count().max(1)).unwrap_or(u32::MAX);
    let file_key = file_node_id(rel_path);
    let cleaned = strip_tla_comments_and_strings(text);
    let clean_lines: Vec<&str> = cleaned.lines().collect();
    let raw_lines: Vec<&str> = text.lines().collect();
    let kw_set: HashSet<&str> = TLA_KEYWORDS.iter().copied().collect();

    let mut ids = NodeIdAllocator::default();
    let mut nodes = vec![make_file_node(rel_path, line_count)];
    let mut refs = Vec::new();
    let mut facts = FileFacts::new(FileId::INVALID, rel_path, "tla");
    let mut module_name: Option<String> = None;
    let mut pending_decl_list: Option<(NodeKind, u32)> = None;

    let mut idx = 0usize;
    while idx < clean_lines.len() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let trimmed = clean_lines[idx].trim();
        if trimmed.is_empty() {
            pending_decl_list = None;
            idx += 1;
            continue;
        }
        if trimmed.starts_with("====") {
            pending_decl_list = None;
            idx += 1;
            continue;
        }

        // `---- MODULE Name ----`
        if trimmed.starts_with("---") && trimmed.contains("MODULE ") {
            if let Some(rest) = trimmed.split("MODULE ").nth(1) {
                let name = rest
                    .trim()
                    .trim_end_matches('-')
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_owned();
                if !name.is_empty() {
                    let key = ids.generate(rel_path, "module", &name, line_no, 0);
                    nodes.push(ExtractedNode {
                        local_key: key.clone(),
                        kind: NodeKind::Module,
                        name: name.clone(),
                        qualified_name: name.clone(),
                        signature: Some(format!("MODULE {name}")),
                        docstring: None,
                        span: Span::new(line_no, line_count, 0, 0),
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
                    refs.push(ExtractedRef {
                        from_key: file_key.clone(),
                        target_name: name.clone(),
                        receiver: None,
                        edge_kind: EdgeKind::Contains,
                        line: line_no,
                        col: 0,
                        flags: EdgeFlags::empty(),
                    });
                    module_name = Some(name);
                }
            }
            pending_decl_list = None;
            idx += 1;
            continue;
        }

        // `EXTENDS A, B` / `INSTANCE Foo WITH ...`
        if let Some(rest) = trimmed.strip_prefix("EXTENDS ") {
            for mod_name in rest.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let clean = mod_name.split_whitespace().next().unwrap_or("");
                if !clean.is_empty() {
                    facts.imports.push(ImportFact {
                        module_path: clean.to_owned(),
                        imported_names: Vec::new(),
                        alias: None,
                        is_default: true,
                        line: line_no,
                    });
                    refs.push(ExtractedRef {
                        from_key: file_key.clone(),
                        target_name: clean.to_owned(),
                        receiver: None,
                        edge_kind: EdgeKind::Imports,
                        line: line_no,
                        col: 0,
                        flags: EdgeFlags::empty(),
                    });
                }
            }
            pending_decl_list = None;
            idx += 1;
            continue;
        }

        if let Some(rest) = trimmed
            .strip_prefix("LOCAL INSTANCE ")
            .or_else(|| trimmed.strip_prefix("INSTANCE "))
        {
            if let Some(mod_name) = rest.split_whitespace().next() {
                facts.imports.push(ImportFact {
                    module_path: mod_name.to_owned(),
                    imported_names: Vec::new(),
                    alias: None,
                    is_default: true,
                    line: line_no,
                });
                refs.push(ExtractedRef {
                    from_key: file_key.clone(),
                    target_name: mod_name.to_owned(),
                    receiver: None,
                    edge_kind: EdgeKind::Imports,
                    line: line_no,
                    col: 0,
                    flags: EdgeFlags::empty(),
                });
            }
            pending_decl_list = None;
            idx += 1;
            continue;
        }

        // `CONSTANT` / `CONSTANTS` / `VARIABLE` / `VARIABLES`
        let list_decl = trimmed
            .strip_prefix("CONSTANTS ")
            .or_else(|| trimmed.strip_prefix("CONSTANT "))
            .map(|r| (NodeKind::Constant, r))
            .or_else(|| {
                trimmed
                    .strip_prefix("VARIABLES ")
                    .or_else(|| trimmed.strip_prefix("VARIABLE "))
                    .map(|r| (NodeKind::Variable, r))
            })
            .or_else(|| {
                if trimmed == "CONSTANTS" || trimmed == "CONSTANT" {
                    Some((NodeKind::Constant, ""))
                } else if trimmed == "VARIABLES" || trimmed == "VARIABLE" {
                    Some((NodeKind::Variable, ""))
                } else {
                    None
                }
            });
        if let Some((kind, rest)) = list_decl {
            let kind_str = if kind == NodeKind::Constant {
                "constant"
            } else {
                "variable"
            };
            for part in rest.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let name = part.split('(').next().unwrap_or(part).trim();
                if !name.is_empty() && is_ident_start(name.chars().next().unwrap_or(' ')) {
                    let qname = module_name
                        .as_deref()
                        .map_or_else(|| name.to_owned(), |m| format!("{m}.{name}"));
                    let key = ids.generate(rel_path, kind_str, name, line_no, 0);
                    nodes.push(ExtractedNode {
                        local_key: key,
                        kind,
                        name: name.to_owned(),
                        qualified_name: qname,
                        signature: Some(raw_lines.get(idx).copied().unwrap_or(trimmed).trim().to_owned()),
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
                }
            }
            pending_decl_list = if rest.is_empty() || rest.trim_end().ends_with(',') {
                Some((kind, line_no))
            } else {
                None
            };
            idx += 1;
            continue;
        }

        // Continuation of multiline `VARIABLES\n  a,\n  b`
        if let Some((kind, _)) = pending_decl_list {
            if !is_tla_decl_start(trimmed) {
                let kind_str = if kind == NodeKind::Constant {
                    "constant"
                } else {
                    "variable"
                };
                for part in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let name = part.split_whitespace().next().unwrap_or("").trim_end_matches(',');
                    if !name.is_empty() && is_ident_start(name.chars().next().unwrap_or(' ')) {
                        let qname = module_name
                            .as_deref()
                            .map_or_else(|| name.to_owned(), |m| format!("{m}.{name}"));
                        let key = ids.generate(rel_path, kind_str, name, line_no, 0);
                        nodes.push(ExtractedNode {
                            local_key: key,
                            kind,
                            name: name.to_owned(),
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
                            decorators: Vec::new(),
                            metadata_json: None,
                        });
                    }
                }
                if !trimmed.trim_end().ends_with(',') {
                    pending_decl_list = None;
                }
                idx += 1;
                continue;
            }
            pending_decl_list = None;
        }

        // `THEOREM Name == ...`, `LEMMA Name == ...`, `ASSUME ...`
        let theorem_kw = ["THEOREM ", "LEMMA ", "PROPOSITION ", "COROLLARY ", "AXIOM ", "ASSUME ", "ASSUMPTION "]
            .into_iter()
            .find(|kw| trimmed.starts_with(kw));
        if let Some(kw) = theorem_kw {
            let rest = trimmed[kw.len()..].trim();
            let kw_tag = kw.trim().to_ascii_lowercase();
            let (name, body_start) = if let Some((lhs, rhs)) = rest.split_once("==") {
                (lhs.trim().to_owned(), rhs.to_owned())
            } else {
                (format!("{kw_tag}_L{line_no}"), rest.to_owned())
            };
            let mut end_idx = idx;
            let mut body = body_start;
            while end_idx + 1 < clean_lines.len() {
                let next_t = clean_lines[end_idx + 1].trim();
                if next_t.is_empty() || is_tla_decl_start(next_t) {
                    break;
                }
                end_idx += 1;
                body.push('\n');
                body.push_str(next_t);
            }
            let end_line = u32::try_from(end_idx + 1).unwrap_or(u32::MAX);
            let key = ids.generate(rel_path, "function", &name, line_no, 0);
            let qname = module_name
                .as_deref()
                .map_or_else(|| name.clone(), |m| format!("{m}.{name}"));
            nodes.push(ExtractedNode {
                local_key: key.clone(),
                kind: NodeKind::Function,
                name: name.clone(),
                qualified_name: qname,
                signature: Some(raw_lines.get(idx).copied().unwrap_or(trimmed).trim().to_owned()),
                docstring: None,
                span: Span::new(line_no, end_line, 0, 0),
                arity: 0,
                is_exported: true,
                is_test: false,
                validated_must: false,
                validated_may: false,
                macro_heavy: false,
                parent_key: Some(file_key.clone()),
                decorators: vec![kw_tag],
                metadata_json: None,
            });
            let mut seen_ref = HashSet::new();
            for ident in scan_idents(&body) {
                if !kw_set.contains(ident.as_str()) && ident != name && seen_ref.insert(ident.clone()) {
                    refs.push(ExtractedRef {
                        from_key: key.clone(),
                        target_name: ident,
                        receiver: None,
                        edge_kind: EdgeKind::References,
                        line: line_no,
                        col: 0,
                        flags: EdgeFlags::empty(),
                    });
                }
            }
            idx = end_idx + 1;
            continue;
        }

        // `[LOCAL] Op(a, b) == ...`
        let is_local = trimmed.starts_with("LOCAL ");
        let body_line = trimmed.strip_prefix("LOCAL ").unwrap_or(trimmed);
        if let Some((lhs, rhs)) = body_line.split_once("==") {
            let lhs = lhs.trim();
            let (name, params_str) = if let Some((n, p)) = lhs.split_once('(') {
                (n.trim(), p.trim_end_matches(')'))
            } else {
                (lhs, "")
            };
            if !name.is_empty()
                && is_ident_start(name.chars().next().unwrap_or(' '))
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !kw_set.contains(name)
            {
                let params: Vec<String> = params_str
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect();
                let arity = u16::try_from(params.len()).unwrap_or(u16::MAX);
                let mut end_idx = idx;
                let mut body = rhs.to_owned();
                while end_idx + 1 < clean_lines.len() {
                    let next_t = clean_lines[end_idx + 1].trim();
                    if next_t.is_empty() || is_tla_decl_start(next_t) {
                        break;
                    }
                    end_idx += 1;
                    body.push('\n');
                    body.push_str(next_t);
                }
                let end_line = u32::try_from(end_idx + 1).unwrap_or(u32::MAX);
                let key = ids.generate(rel_path, "function", name, line_no, 0);
                let qname = module_name
                    .as_deref()
                    .map_or_else(|| name.to_owned(), |m| format!("{m}.{name}"));
                let sig = raw_lines.get(idx).copied().unwrap_or(trimmed).trim().to_owned();
                nodes.push(ExtractedNode {
                    local_key: key.clone(),
                    kind: NodeKind::Function,
                    name: name.to_owned(),
                    qualified_name: qname,
                    signature: Some(sig),
                    docstring: None,
                    span: Span::new(line_no, end_line, 0, 0),
                    arity,
                    is_exported: !is_local,
                    is_test: false,
                    validated_must: false,
                    validated_may: false,
                    macro_heavy: false,
                    parent_key: Some(file_key.clone()),
                    decorators: Vec::new(),
                    metadata_json: None,
                });
                let param_set: HashSet<&str> = params.iter().map(String::as_str).collect();
                let mut seen_ref = HashSet::new();
                for ident in scan_idents(&body) {
                    if !kw_set.contains(ident.as_str())
                        && !param_set.contains(ident.as_str())
                        && ident != name
                        && seen_ref.insert(ident.clone())
                    {
                        refs.push(ExtractedRef {
                            from_key: key.clone(),
                            target_name: ident,
                            receiver: None,
                            edge_kind: EdgeKind::Calls,
                            line: line_no,
                            col: 0,
                            flags: EdgeFlags::empty(),
                        });
                    }
                }
                idx = end_idx + 1;
                continue;
            }
        }

        idx += 1;
    }

    ExtractedFile {
        rel_path: rel_path.to_owned(),
        language: "tla".to_owned(),
        content_hash,
        nodes,
        refs,
        file_facts: facts,
        warnings: Vec::new(),
    }
}

// ============================================================================
// Spock (`.spock`)
// ============================================================================

const SPOCK_KEYWORDS: &[&str] = &[
    "action", "all", "and", "any", "as", "assert", "bool", "Bool", "const", "else", "enum",
    "exists", "false", "fn", "for", "if", "impl", "import", "in", "init", "Int", "invariants",
    "let", "Map", "match", "model", "next", "None", "not", "Option", "or", "require", "return",
    "self", "Set", "Some", "step_properties", "String", "struct", "symmetry", "true", "type",
    "where",
];

fn strip_c_style_comments_and_strings(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut in_block = false;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(' ');
                out.push(' ');
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            out.push(if b == b'\n' { '\n' } else { ' ' });
            i += 1;
            continue;
        }
        if in_block {
            if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                in_block = false;
                out.push(' ');
                out.push(' ');
                i += 2;
                continue;
            }
            out.push(if b == b'\n' { '\n' } else { ' ' });
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            in_block = true;
            out.push(' ');
            out.push(' ');
            i += 2;
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push(' ');
            i += 1;
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn find_matching_brace_line(lines: &[&str], start_idx: usize) -> usize {
    let mut depth = 0i32;
    let mut opened = false;
    for (offset, line) in lines[start_idx..].iter().enumerate() {
        for ch in line.chars() {
            if ch == '{' {
                depth += 1;
                opened = true;
            } else if ch == '}' {
                depth -= 1;
                if opened && depth == 0 {
                    return start_idx + offset;
                }
            }
        }
    }
    start_idx
}

pub(crate) fn extract_spock_fallback(
    rel_path: &str,
    text: &str,
    content_hash: [u8; 32],
) -> ExtractedFile {
    let line_count = u32::try_from(text.lines().count().max(1)).unwrap_or(u32::MAX);
    let file_key = file_node_id(rel_path);
    let cleaned = strip_c_style_comments_and_strings(text);
    let clean_lines: Vec<&str> = cleaned.lines().collect();
    let raw_lines: Vec<&str> = text.lines().collect();
    let kw_set: HashSet<&str> = SPOCK_KEYWORDS.iter().copied().collect();

    let mut ids = NodeIdAllocator::default();
    let mut nodes = vec![make_file_node(rel_path, line_count)];
    let mut refs = Vec::new();
    let mut facts = FileFacts::new(FileId::INVALID, rel_path, "spock");

    let mut current_impl: Option<(String, usize)> = None;
    let mut idx = 0usize;

    while idx < clean_lines.len() {
        if let Some((_, impl_end)) = current_impl
            && idx > impl_end
        {
            current_impl = None;
        }
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let trimmed = clean_lines[idx].trim();
        if trimmed.is_empty() {
            idx += 1;
            continue;
        }

        // `import foo`
        if let Some(rest) = trimmed.strip_prefix("import ") {
            let mod_path = rest.trim().trim_end_matches(';').trim();
            if !mod_path.is_empty() {
                facts.imports.push(ImportFact {
                    module_path: mod_path.to_owned(),
                    imported_names: Vec::new(),
                    alias: None,
                    is_default: true,
                    line: line_no,
                });
                refs.push(ExtractedRef {
                    from_key: file_key.clone(),
                    target_name: mod_path.to_owned(),
                    receiver: None,
                    edge_kind: EdgeKind::Imports,
                    line: line_no,
                    col: 0,
                    flags: EdgeFlags::empty(),
                });
            }
            idx += 1;
            continue;
        }

        // `impl Name {`
        if let Some(rest) = trimmed.strip_prefix("impl ") {
            let name = rest
                .split('{')
                .next()
                .unwrap_or("")
                .trim()
                .to_owned();
            if !name.is_empty() && trimmed.contains('{') {
                let end_idx = find_matching_brace_line(&clean_lines, idx);
                current_impl = Some((name, end_idx));
                idx += 1;
                continue;
            }
        }

        // `const NAME: Type = ...;`
        if let Some(rest) = trimmed.strip_prefix("const ") {
            let name = rest
                .split([':', '=', ';'])
                .next()
                .unwrap_or("")
                .trim()
                .to_owned();
            if !name.is_empty() && is_ident_start(name.chars().next().unwrap_or(' ')) {
                let key = ids.generate(rel_path, "constant", &name, line_no, 0);
                nodes.push(ExtractedNode {
                    local_key: key,
                    kind: NodeKind::Constant,
                    name: name.clone(),
                    qualified_name: name,
                    signature: Some(raw_lines.get(idx).copied().unwrap_or(trimmed).trim().to_owned()),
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
            }
            idx += 1;
            continue;
        }

        // `struct Name { ... }`
        if let Some(rest) = trimmed.strip_prefix("struct ") {
            let name = rest
                .split(['{', '<', ' '])
                .next()
                .unwrap_or("")
                .trim()
                .to_owned();
            if !name.is_empty() {
                let end_idx = if trimmed.contains('{') {
                    find_matching_brace_line(&clean_lines, idx)
                } else {
                    idx
                };
                let end_line = u32::try_from(end_idx + 1).unwrap_or(u32::MAX);
                let skey = ids.generate(rel_path, "struct", &name, line_no, 0);
                nodes.push(ExtractedNode {
                    local_key: skey.clone(),
                    kind: NodeKind::Struct,
                    name: name.clone(),
                    qualified_name: name.clone(),
                    signature: Some(format!("struct {name}")),
                    docstring: None,
                    span: Span::new(line_no, end_line, 0, 0),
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
                // Emit direct struct fields (`field: Type`).
                for (fi, line) in clean_lines
                    .iter()
                    .enumerate()
                    .take(end_idx + 1)
                    .skip(idx + 1)
                {
                    let ft = line.trim();
                    if ft.starts_with('}') || ft.is_empty() {
                        continue;
                    }
                    if let Some((fname, _)) = ft.split_once(':') {
                        let fname = fname.trim();
                        if !fname.is_empty()
                            && fname.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        {
                            let fline = u32::try_from(fi + 1).unwrap_or(u32::MAX);
                            let fkey = ids.generate(rel_path, "field", fname, fline, 0);
                            nodes.push(ExtractedNode {
                                local_key: fkey,
                                kind: NodeKind::Field,
                                name: fname.to_owned(),
                                qualified_name: format!("{name}.{fname}"),
                                signature: Some(
                                    raw_lines.get(fi).copied().unwrap_or(ft).trim().to_owned(),
                                ),
                                docstring: None,
                                span: Span::new(fline, fline, 0, 0),
                                arity: 0,
                                is_exported: true,
                                is_test: false,
                                validated_must: false,
                                validated_may: false,
                                macro_heavy: false,
                                parent_key: Some(skey.clone()),
                                decorators: Vec::new(),
                                metadata_json: None,
                            });
                        }
                    }
                }
                idx = end_idx + 1;
                continue;
            }
        }

        // `type Name;` or `type Name = | Variant ...` or `type Name = Alias;`
        if let Some(rest) = trimmed.strip_prefix("type ") {
            let name = rest
                .split(['=', ';', ' '])
                .next()
                .unwrap_or("")
                .trim()
                .to_owned();
            if !name.is_empty() && is_ident_start(name.chars().next().unwrap_or(' ')) {
                let mut end_idx = idx;
                let mut is_enum = trimmed.contains('|');
                if !trimmed.contains(';') {
                    while end_idx + 1 < clean_lines.len() {
                        let nt = clean_lines[end_idx + 1].trim();
                        if nt.starts_with('|') {
                            is_enum = true;
                            end_idx += 1;
                        } else if nt.is_empty()
                            || nt.starts_with("type ")
                            || nt.starts_with("const ")
                            || nt.starts_with("struct ")
                            || nt.starts_with("fn ")
                            || nt.starts_with("action ")
                            || nt.starts_with("impl ")
                            || nt.starts_with("model ")
                        {
                            break;
                        } else {
                            end_idx += 1;
                        }
                    }
                }
                let end_line = u32::try_from(end_idx + 1).unwrap_or(u32::MAX);
                let kind = if is_enum {
                    NodeKind::Enum
                } else {
                    NodeKind::TypeAlias
                };
                let kind_str = if is_enum { "enum" } else { "type" };
                let ekey = ids.generate(rel_path, kind_str, &name, line_no, 0);
                nodes.push(ExtractedNode {
                    local_key: ekey.clone(),
                    kind,
                    name: name.clone(),
                    qualified_name: name.clone(),
                    signature: Some(raw_lines.get(idx).copied().unwrap_or(trimmed).trim().to_owned()),
                    docstring: None,
                    span: Span::new(line_no, end_line, 0, 0),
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
                if is_enum {
                    for (vi, line) in clean_lines
                        .iter()
                        .enumerate()
                        .take(end_idx + 1)
                        .skip(idx)
                    {
                        let vt = line.trim();
                        if let Some(after_bar) = vt.split_once('|').map(|(_, r)| r) {
                            for seg in after_bar.split('|') {
                                let vname = seg
                                    .trim()
                                    .split(['(', '{', ' ', ';'])
                                    .next()
                                    .unwrap_or("")
                                    .trim();
                                if !vname.is_empty()
                                    && is_ident_start(vname.chars().next().unwrap_or(' '))
                                {
                                    let vline = u32::try_from(vi + 1).unwrap_or(u32::MAX);
                                    let vkey = ids.generate(rel_path, "enum_member", vname, vline, 0);
                                    nodes.push(ExtractedNode {
                                        local_key: vkey,
                                        kind: NodeKind::EnumMember,
                                        name: vname.to_owned(),
                                        qualified_name: format!("{name}::{vname}"),
                                        signature: None,
                                        docstring: None,
                                        span: Span::new(vline, vline, 0, 0),
                                        arity: 0,
                                        is_exported: true,
                                        is_test: false,
                                        validated_must: false,
                                        validated_may: false,
                                        macro_heavy: false,
                                        parent_key: Some(ekey.clone()),
                                        decorators: Vec::new(),
                                        metadata_json: None,
                                    });
                                }
                            }
                        }
                    }
                }
                idx = end_idx + 1;
                continue;
            }
        }

        // `model name { ... }`
        if let Some(rest) = trimmed.strip_prefix("model ") {
            let name = rest.split(['{', ' ']).next().unwrap_or("").trim().to_owned();
            if !name.is_empty() {
                let end_idx = if trimmed.contains('{') {
                    find_matching_brace_line(&clean_lines, idx)
                } else {
                    idx
                };
                let end_line = u32::try_from(end_idx + 1).unwrap_or(u32::MAX);
                let mkey = ids.generate(rel_path, "module", &name, line_no, 0);
                nodes.push(ExtractedNode {
                    local_key: mkey.clone(),
                    kind: NodeKind::Module,
                    name: name.clone(),
                    qualified_name: name,
                    signature: Some(raw_lines.get(idx).copied().unwrap_or(trimmed).trim().to_owned()),
                    docstring: None,
                    span: Span::new(line_no, end_line, 0, 0),
                    arity: 0,
                    is_exported: true,
                    is_test: false,
                    validated_must: false,
                    validated_may: false,
                    macro_heavy: false,
                    parent_key: Some(file_key.clone()),
                    decorators: vec!["spock_model".to_owned()],
                    metadata_json: None,
                });
                let body = clean_lines[idx..=end_idx].join("\n");
                let mut seen_ref = HashSet::new();
                for (recv, target) in scan_qualified_refs(&body) {
                    if !kw_set.contains(target.as_str())
                        && seen_ref.insert((recv.clone(), target.clone()))
                    {
                        refs.push(ExtractedRef {
                            from_key: mkey.clone(),
                            target_name: target,
                            receiver: recv,
                            edge_kind: EdgeKind::References,
                            line: line_no,
                            col: 0,
                            flags: EdgeFlags::empty(),
                        });
                    }
                }
                idx = end_idx + 1;
                continue;
            }
        }

        // `[action | fn] name(params) ... { ... }`
        let fn_info = trimmed
            .strip_prefix("action ")
            .map(|r| (true, r))
            .or_else(|| trimmed.strip_prefix("fn ").map(|r| (false, r)));
        if let Some((is_action, rest)) = fn_info {
            let name = rest.split(['(', '{', ' ']).next().unwrap_or("").trim().to_owned();
            if !name.is_empty() && is_ident_start(name.chars().next().unwrap_or(' ')) {
                let end_idx = find_matching_brace_line(&clean_lines, idx);
                let end_line = u32::try_from(end_idx + 1).unwrap_or(u32::MAX);
                let params_str = rest
                    .split_once('(')
                    .and_then(|(_, after)| after.split_once(')').map(|(p, _)| p))
                    .unwrap_or("");
                let arity = u16::try_from(
                    params_str
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .count(),
                )
                .unwrap_or(0);
                let (kind, kind_str, qname, decorators) = if let Some((ref imp, _)) = current_impl {
                    let dec = if is_action {
                        vec!["action".to_owned()]
                    } else {
                        Vec::new()
                    };
                    (NodeKind::Method, "method", format!("{imp}::{name}"), dec)
                } else {
                    let dec = if is_action {
                        vec!["action".to_owned()]
                    } else {
                        Vec::new()
                    };
                    (NodeKind::Function, "function", name.clone(), dec)
                };
                let fkey = ids.generate(rel_path, kind_str, &qname, line_no, 0);
                nodes.push(ExtractedNode {
                    local_key: fkey.clone(),
                    kind,
                    name: name.clone(),
                    qualified_name: qname,
                    signature: Some(raw_lines.get(idx).copied().unwrap_or(trimmed).trim().to_owned()),
                    docstring: None,
                    span: Span::new(line_no, end_line, 0, 0),
                    arity,
                    is_exported: true,
                    is_test: false,
                    validated_must: false,
                    validated_may: false,
                    macro_heavy: false,
                    parent_key: Some(file_key.clone()),
                    decorators,
                    metadata_json: None,
                });
                let body = clean_lines[idx..=end_idx].join("\n");
                let mut seen_ref = HashSet::new();
                for (recv, target) in scan_qualified_refs(&body) {
                    if !kw_set.contains(target.as_str())
                        && target != name
                        && seen_ref.insert((recv.clone(), target.clone()))
                    {
                        refs.push(ExtractedRef {
                            from_key: fkey.clone(),
                            target_name: target,
                            receiver: recv,
                            edge_kind: EdgeKind::Calls,
                            line: line_no,
                            col: 0,
                            flags: EdgeFlags::empty(),
                        });
                    }
                }
                idx = end_idx + 1;
                continue;
            }
        }

        idx += 1;
    }

    ExtractedFile {
        rel_path: rel_path.to_owned(),
        language: "spock".to_owned(),
        content_hash,
        nodes,
        refs,
        file_facts: facts,
        warnings: Vec::new(),
    }
}

// ============================================================================
// Lean 4 (`.lean`)
// ============================================================================

const LEAN_KEYWORDS: &[&str] = &[
    "abbrev", "axiom", "by", "class", "def", "deriving", "do", "else", "end", "example",
    "extends", "for", "fun", "have", "if", "import", "in", "inductive", "instance", "lemma",
    "let", "macro", "match", "mutual", "namespace", "noncomputable", "opaque", "open", "partial",
    "private", "protected", "return", "section", "set_option", "show", "structure", "syntax",
    "then", "theorem", "unsafe", "variable", "where", "with", "Prop", "Type", "Sort", "Nat",
    "Int", "Bool", "String", "Unit", "List", "Array", "Option", "Except", "IO", "true", "false",
];

fn strip_lean_comments_and_strings(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut block_depth = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(' ');
                out.push(' ');
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            out.push(if b == b'\n' { '\n' } else { ' ' });
            i += 1;
            continue;
        }
        if block_depth > 0 {
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
                block_depth += 1;
                out.push(' ');
                out.push(' ');
                i += 2;
                continue;
            }
            if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                block_depth -= 1;
                out.push(' ');
                out.push(' ');
                i += 2;
                continue;
            }
            out.push(if b == b'\n' { '\n' } else { ' ' });
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            block_depth = 1;
            out.push(' ');
            out.push(' ');
            i += 2;
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push(' ');
            i += 1;
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn capture_lean_docstring(raw_lines: &[&str], decl_idx: usize) -> Option<String> {
    if decl_idx == 0 {
        return None;
    }
    let mut end = decl_idx;
    while end > 0 && raw_lines[end - 1].trim().is_empty() {
        end -= 1;
    }
    if end == 0 {
        return None;
    }
    let last = raw_lines[end - 1].trim();
    if !last.ends_with("-/") {
        return None;
    }
    let mut start = end - 1;
    loop {
        if raw_lines[start].trim().starts_with("/--") {
            let doc = raw_lines[start..end].join("\n");
            return Some(doc.trim().to_owned());
        }
        if start == 0 || raw_lines[start].trim().starts_with("/-") {
            return None;
        }
        start -= 1;
    }
}

fn is_lean_decl_line(trimmed: &str) -> bool {
    let mut rest = trimmed;
    for pref in ["private ", "protected ", "noncomputable ", "partial ", "unsafe "] {
        if let Some(r) = rest.strip_prefix(pref) {
            rest = r;
        }
    }
    let first = rest.split_whitespace().next().unwrap_or("");
    matches!(
        first,
        "def"
            | "theorem"
            | "lemma"
            | "abbrev"
            | "opaque"
            | "axiom"
            | "macro"
            | "elab"
            | "syntax"
            | "structure"
            | "inductive"
            | "class"
            | "instance"
            | "namespace"
            | "section"
            | "end"
            | "import"
            | "open"
    )
}

pub(crate) fn extract_lean_fallback(
    rel_path: &str,
    text: &str,
    content_hash: [u8; 32],
) -> ExtractedFile {
    let line_count = u32::try_from(text.lines().count().max(1)).unwrap_or(u32::MAX);
    let file_key = file_node_id(rel_path);
    let cleaned = strip_lean_comments_and_strings(text);
    let clean_lines: Vec<&str> = cleaned.lines().collect();
    let raw_lines: Vec<&str> = text.lines().collect();
    let kw_set: HashSet<&str> = LEAN_KEYWORDS.iter().copied().collect();

    let mut ids = NodeIdAllocator::default();
    let mut nodes = vec![make_file_node(rel_path, line_count)];
    let mut refs = Vec::new();
    let mut facts = FileFacts::new(FileId::INVALID, rel_path, "lean");
    let mut ns_stack: Vec<String> = Vec::new();

    let mut idx = 0usize;
    while idx < clean_lines.len() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let trimmed = clean_lines[idx].trim();
        if trimmed.is_empty() || trimmed.starts_with('@') || trimmed.starts_with('#') {
            idx += 1;
            continue;
        }

        // `import Mod.Sub`
        if let Some(rest) = trimmed.strip_prefix("import ") {
            let mod_path = rest.split_whitespace().next().unwrap_or("").trim();
            if !mod_path.is_empty() {
                facts.imports.push(ImportFact {
                    module_path: mod_path.to_owned(),
                    imported_names: Vec::new(),
                    alias: None,
                    is_default: true,
                    line: line_no,
                });
                refs.push(ExtractedRef {
                    from_key: file_key.clone(),
                    target_name: mod_path.to_owned(),
                    receiver: None,
                    edge_kind: EdgeKind::Imports,
                    line: line_no,
                    col: 0,
                    flags: EdgeFlags::empty(),
                });
            }
            idx += 1;
            continue;
        }

        // `open Foo Bar`
        if let Some(rest) = trimmed.strip_prefix("open ") {
            for mod_path in rest.split_whitespace() {
                if mod_path == "in" || mod_path == "scoped" {
                    break;
                }
                facts.imports.push(ImportFact {
                    module_path: mod_path.to_owned(),
                    imported_names: Vec::new(),
                    alias: None,
                    is_default: false,
                    line: line_no,
                });
            }
            idx += 1;
            continue;
        }

        // `namespace Foo`
        if let Some(rest) = trimmed.strip_prefix("namespace ") {
            let ns = rest.split_whitespace().next().unwrap_or("").trim();
            if !ns.is_empty() {
                ns_stack.push(ns.to_owned());
                let qname = ns_stack.join(".");
                let key = ids.generate(rel_path, "namespace", &qname, line_no, 0);
                nodes.push(ExtractedNode {
                    local_key: key,
                    kind: NodeKind::Namespace,
                    name: ns.to_owned(),
                    qualified_name: qname,
                    signature: Some(format!("namespace {ns}")),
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
            }
            idx += 1;
            continue;
        }

        if trimmed == "end" || trimmed.starts_with("end ") {
            ns_stack.pop();
            idx += 1;
            continue;
        }

        // Strip modifiers (`private`, `protected`, `noncomputable`, `partial`, `unsafe`).
        let mut is_private = false;
        let mut rest = trimmed;
        loop {
            if let Some(r) = rest.strip_prefix("private ") {
                is_private = true;
                rest = r.trim_start();
            } else if let Some(r) = rest
                .strip_prefix("protected ")
                .or_else(|| rest.strip_prefix("noncomputable "))
                .or_else(|| rest.strip_prefix("partial "))
                .or_else(|| rest.strip_prefix("unsafe "))
            {
                rest = r.trim_start();
            } else {
                break;
            }
        }

        let Some((kw, after)) = rest.split_once(' ') else {
            idx += 1;
            continue;
        };
        let after = after.trim();
        let (kind, kind_str, decorator): (NodeKind, &str, Option<&str>) = match kw {
            "def" | "abbrev" | "opaque" | "macro" | "elab" | "syntax" => {
                (NodeKind::Function, "function", (kw != "def").then_some(kw))
            }
            "theorem" | "lemma" | "axiom" => (NodeKind::Function, "function", Some(kw)),
            "structure" => (NodeKind::Struct, "struct", None),
            "inductive" => (NodeKind::Enum, "enum", None),
            "class" => (NodeKind::Trait, "trait", None),
            "instance" => (NodeKind::Function, "function", Some("instance")),
            _ => {
                idx += 1;
                continue;
            }
        };

        let mut end_idx = idx;
        while end_idx + 1 < clean_lines.len() {
            let nt = clean_lines[end_idx + 1].trim();
            if nt.is_empty() && !clean_lines[end_idx].trim().ends_with("where") {
                break;
            }
            if is_lean_decl_line(nt) {
                break;
            }
            end_idx += 1;
        }
        let end_line = u32::try_from(end_idx + 1).unwrap_or(u32::MAX);

        let name = if kw == "instance" {
            // `instance [name] : ClassName ...`
            if let Some((lhs, _)) = after.split_once(':') {
                let candidate = lhs.split_whitespace().next().unwrap_or("");
                if !candidate.is_empty() && !candidate.starts_with('[') && !candidate.starts_with('{')
                {
                    candidate.to_owned()
                } else {
                    format!("instance_L{line_no}")
                }
            } else {
                format!("instance_L{line_no}")
            }
        } else {
            after
                .split([':', '(', '{', '[', ' ', ','])
                .next()
                .unwrap_or("")
                .trim()
                .to_owned()
        };
        if name.is_empty() || !is_ident_start(name.chars().next().unwrap_or(' ')) {
            idx = end_idx + 1;
            continue;
        }

        let qname = if ns_stack.is_empty() {
            name.clone()
        } else {
            format!("{}.{name}", ns_stack.join("."))
        };
        let key = ids.generate(rel_path, kind_str, &qname, line_no, 0);
        let doc = capture_lean_docstring(&raw_lines, idx);
        let decorators = decorator.map(|d| vec![d.to_owned()]).unwrap_or_default();

        nodes.push(ExtractedNode {
            local_key: key.clone(),
            kind,
            name: name.clone(),
            qualified_name: qname.clone(),
            signature: Some(raw_lines.get(idx).copied().unwrap_or(trimmed).trim().to_owned()),
            docstring: doc,
            span: Span::new(line_no, end_line, 0, 0),
            arity: 0,
            is_exported: !is_private,
            is_test: false,
            validated_must: false,
            validated_may: false,
            macro_heavy: false,
            parent_key: Some(file_key.clone()),
            decorators,
            metadata_json: None,
        });

        // For `inductive`, emit `| ctor` constructors as `EnumMember`.
        if kw == "inductive" {
            for (ci, line) in clean_lines
                .iter()
                .enumerate()
                .take(end_idx + 1)
                .skip(idx + 1)
            {
                let ct = line.trim();
                if let Some(ctor_rest) = ct.strip_prefix('|') {
                    let cname = ctor_rest
                        .trim()
                        .split([':', '(', ' ', '{'])
                        .next()
                        .unwrap_or("")
                        .trim();
                    if !cname.is_empty() && is_ident_start(cname.chars().next().unwrap_or(' ')) {
                        let cline = u32::try_from(ci + 1).unwrap_or(u32::MAX);
                        let ckey = ids.generate(rel_path, "enum_member", cname, cline, 0);
                        nodes.push(ExtractedNode {
                            local_key: ckey,
                            kind: NodeKind::EnumMember,
                            name: cname.to_owned(),
                            qualified_name: format!("{qname}.{cname}"),
                            signature: None,
                            docstring: None,
                            span: Span::new(cline, cline, 0, 0),
                            arity: 0,
                            is_exported: !is_private,
                            is_test: false,
                            validated_must: false,
                            validated_may: false,
                            macro_heavy: false,
                            parent_key: Some(key.clone()),
                            decorators: Vec::new(),
                            metadata_json: None,
                        });
                    }
                }
            }
        }

        // For `instance`, link `Implements` to the class after `:`.
        if kw == "instance"
            && let Some((_, rhs)) = after.split_once(':')
            && let Some(class_name) = rhs.split_whitespace().next()
        {
            let clean_class = class_name.trim_matches(['(', ')', ',']);
            if !clean_class.is_empty() && is_ident_start(clean_class.chars().next().unwrap_or(' ')) {
                refs.push(ExtractedRef {
                    from_key: key.clone(),
                    target_name: clean_class.to_owned(),
                    receiver: None,
                    edge_kind: EdgeKind::Implements,
                    line: line_no,
                    col: 0,
                    flags: EdgeFlags::empty(),
                });
            }
        }

        // Emit body identifier references.
        let body = clean_lines[idx..=end_idx].join("\n");
        let mut seen_ref = HashSet::new();
        for ident in scan_idents(&body) {
            if !kw_set.contains(ident.as_str()) && ident != name && seen_ref.insert(ident.clone()) {
                refs.push(ExtractedRef {
                    from_key: key.clone(),
                    target_name: ident,
                    receiver: None,
                    edge_kind: EdgeKind::References,
                    line: line_no,
                    col: 0,
                    flags: EdgeFlags::empty(),
                });
            }
        }

        idx = end_idx + 1;
    }

    ExtractedFile {
        rel_path: rel_path.to_owned(),
        language: "lean".to_owned(),
        content_hash,
        nodes,
        refs,
        file_facts: facts,
        warnings: Vec::new(),
    }
}

// ============================================================================
// Tree-sitter CST Extraction + Error-Resilient Fallback Merge
// ============================================================================

#[inline]
fn node_text<'a>(src: &'a str, node: crate::tree::Node<'_>) -> &'a str {
    let range = node.byte_range();
    src.get(range).unwrap_or("")
}

#[inline]
fn node_span(node: crate::tree::Node<'_>) -> Span {
    let s = node.start_position();
    let e = node.end_position();
    Span::new(
        u32::try_from(s.row + 1).unwrap_or(u32::MAX),
        u32::try_from(e.row + 1).unwrap_or(u32::MAX),
        u16::try_from(s.column).unwrap_or(u16::MAX),
        u16::try_from(e.column).unwrap_or(u16::MAX),
    )
}

#[inline]
fn start_line(node: crate::tree::Node<'_>) -> u32 {
    u32::try_from(node.start_position().row + 1).unwrap_or(u32::MAX)
}

#[inline]
fn first_line_sig(src: &str, node: crate::tree::Node<'_>) -> String {
    let t = node_text(src, node);
    t.lines().next().unwrap_or("").trim().to_owned()
}

fn leading_doc_comment(src: &str, node: crate::tree::Node<'_>, prefixes: &[&str]) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    let mut cur = node.prev_sibling();
    while let Some(prev) = cur {
        let k = prev.kind();
        if k == "line_comment" || k == "doc_comment" || k == "comment" || k == "block_comment" {
            let raw = node_text(src, prev).trim();
            if let Some(matched) = prefixes.iter().find_map(|p| raw.strip_prefix(p)) {
                let cleaned = matched
                    .strip_suffix("-/")
                    .or_else(|| matched.strip_suffix("*)"))
                    .or_else(|| matched.strip_suffix("*/"))
                    .unwrap_or(matched)
                    .trim();
                if !cleaned.is_empty() {
                    parts.push(cleaned.to_owned());
                }
                cur = prev.prev_sibling();
                continue;
            }
        }
        break;
    }
    if parts.is_empty() {
        None
    } else {
        parts.reverse();
        Some(parts.join("\n"))
    }
}

fn merge_fallback(primary: &mut ExtractedFile, fallback: ExtractedFile) {
    let mut seen_nodes: HashSet<(NodeKind, String, u32)> = primary
        .nodes
        .iter()
        .map(|n| (n.kind, n.name.clone(), n.span.start_line))
        .collect();
    let mut seen_imports: HashSet<(u32, String)> = primary
        .file_facts
        .imports
        .iter()
        .map(|i| (i.line, i.module_path.clone()))
        .collect();
    let mut seen_refs: HashSet<(EdgeKind, String, u32)> = primary
        .refs
        .iter()
        .map(|r| (r.edge_kind, r.target_name.clone(), r.line))
        .collect();
    let mut added_keys: HashSet<String> = HashSet::new();

    for node in fallback.nodes {
        if node.kind == NodeKind::File {
            continue;
        }
        let sig = (node.kind, node.name.clone(), node.span.start_line);
        if seen_nodes.insert(sig) {
            added_keys.insert(node.local_key.clone());
            primary.nodes.push(node);
        }
    }
    for imp in fallback.file_facts.imports {
        if seen_imports.insert((imp.line, imp.module_path.clone())) {
            primary.file_facts.imports.push(imp);
        }
    }
    for r in fallback.refs {
        let is_important = matches!(
            r.edge_kind,
            EdgeKind::Imports | EdgeKind::Implements | EdgeKind::Contains
        );
        if (is_important || added_keys.contains(&r.from_key))
            && seen_refs.insert((r.edge_kind, r.target_name.clone(), r.line))
        {
            primary.refs.push(r);
        }
    }
}

pub(crate) fn extract_with_tree(
    rel_path: &str,
    text: &str,
    content_hash: [u8; 32],
    language: &str,
) -> Result<ExtractedFile, String> {
    let grammar = crate::langs::grammar_for(language)
        .ok_or_else(|| format!("no tree-sitter grammar for {language}"))?;
    let mut parser = crate::tree::Parser::new();
    parser
        .set_language(&grammar)
        .map_err(|e| format!("failed to configure {language} grammar: {e}"))?;
    let tree = crate::tree::parse(&mut parser, text, language)?;
    let root = tree.root_node();
    let has_error = root.has_error();

    let mut out = match language {
        "spock" => extract_spock_tree(rel_path, text, content_hash, root),
        "tla" => extract_tla_tree(rel_path, text, content_hash, root),
        "lean" => extract_lean_tree(rel_path, text, content_hash, root),
        _ => return Err(format!("unsupported formal spec language: {language}")),
    };

    if has_error {
        let fallback = match language {
            "spock" => extract_spock_fallback(rel_path, text, content_hash),
            "tla" => extract_tla_fallback(rel_path, text, content_hash),
            "lean" => extract_lean_fallback(rel_path, text, content_hash),
            _ => unreachable!(),
        };
        merge_fallback(&mut out, fallback);
    }

    Ok(out)
}

#[cfg(test)]
pub(crate) fn extract_tla(rel_path: &str, text: &str, content_hash: [u8; 32]) -> ExtractedFile {
    extract_with_tree(rel_path, text, content_hash, "tla")
        .unwrap_or_else(|_| extract_tla_fallback(rel_path, text, content_hash))
}

#[cfg(test)]
pub(crate) fn extract_spock(rel_path: &str, text: &str, content_hash: [u8; 32]) -> ExtractedFile {
    extract_with_tree(rel_path, text, content_hash, "spock")
        .unwrap_or_else(|_| extract_spock_fallback(rel_path, text, content_hash))
}

#[cfg(test)]
pub(crate) fn extract_lean(rel_path: &str, text: &str, content_hash: [u8; 32]) -> ExtractedFile {
    extract_with_tree(rel_path, text, content_hash, "lean")
        .unwrap_or_else(|_| extract_lean_fallback(rel_path, text, content_hash))
}

// ----------------------------------------------------------------------------
// Spock CST walker
// ----------------------------------------------------------------------------

fn spock_collect_refs(
    src: &str,
    node: crate::tree::Node<'_>,
    from_key: &str,
    kw_set: &HashSet<&str>,
    refs: &mut Vec<ExtractedRef>,
    seen: &mut HashSet<(Option<String>, String, EdgeKind, u32)>,
) {
    let mut stack = vec![node];
    while let Some(cur) = stack.pop() {
        let kind = cur.kind();
        if matches!(kind, "line_comment" | "block_comment" | "string_literal") {
            continue;
        }
        let line = start_line(cur);
        match kind {
            "scoped_identifier" => {
                let recv = cur
                    .child_by_field_name("path")
                    .or_else(|| cur.named_child(0))
                    .map(|n| node_text(src, n).trim().to_owned());
                let name = cur
                    .child_by_field_name("name")
                    .or_else(|| cur.named_child(1))
                    .map(|n| node_text(src, n).trim().to_owned());
                if let Some(target) = name
                    && !target.is_empty()
                    && !kw_set.contains(target.as_str())
                {
                    let edge_kind = if cur.parent().is_some_and(|p| p.kind() == "call_expression") {
                        EdgeKind::Calls
                    } else {
                        EdgeKind::References
                    };
                    if seen.insert((recv.clone(), target.clone(), edge_kind, line)) {
                        refs.push(ExtractedRef {
                            from_key: from_key.to_owned(),
                            target_name: target,
                            receiver: recv,
                            edge_kind,
                            line,
                            col: 0,
                            flags: EdgeFlags::empty(),
                        });
                    }
                }
                continue;
            }
            "call_expression" => {
                if let Some(callee) = cur.child_by_field_name("function").or_else(|| cur.named_child(0)) {
                    let ck = callee.kind();
                    if ck == "identifier" {
                        let name = node_text(src, callee).trim().to_owned();
                        if !name.is_empty()
                            && !kw_set.contains(name.as_str())
                            && seen.insert((None, name.clone(), EdgeKind::Calls, line))
                        {
                            refs.push(ExtractedRef {
                                from_key: from_key.to_owned(),
                                target_name: name,
                                receiver: None,
                                edge_kind: EdgeKind::Calls,
                                line,
                                col: 0,
                                flags: EdgeFlags::empty(),
                            });
                        }
                    } else if ck == "scoped_identifier" {
                        let recv = callee
                            .child_by_field_name("path")
                            .or_else(|| callee.named_child(0))
                            .map(|n| node_text(src, n).trim().to_owned());
                        let name = callee
                            .child_by_field_name("name")
                            .or_else(|| callee.named_child(1))
                            .map(|n| node_text(src, n).trim().to_owned());
                        if let Some(target) = name
                            && !target.is_empty()
                            && seen.insert((recv.clone(), target.clone(), EdgeKind::Calls, line))
                        {
                            refs.push(ExtractedRef {
                                from_key: from_key.to_owned(),
                                target_name: target,
                                receiver: recv,
                                edge_kind: EdgeKind::Calls,
                                line,
                                col: 0,
                                flags: EdgeFlags::empty(),
                            });
                        }
                    }
                }
            }
            "method_call_expression" => {
                if let Some(method) = cur.child_by_field_name("method") {
                    let name = node_text(src, method).trim().to_owned();
                    let recv = cur
                        .child_by_field_name("receiver")
                        .map(|n| node_text(src, n).trim().to_owned())
                        .filter(|r| !r.is_empty() && r.len() <= 64 && !r.contains('\n'));
                    if !name.is_empty()
                        && seen.insert((recv.clone(), name.clone(), EdgeKind::Calls, line))
                    {
                        refs.push(ExtractedRef {
                            from_key: from_key.to_owned(),
                            target_name: name,
                            receiver: recv,
                            edge_kind: EdgeKind::Calls,
                            line,
                            col: 0,
                            flags: EdgeFlags::empty(),
                        });
                    }
                }
            }
            "identifier" => {
                let name = node_text(src, cur).trim();
                if !name.is_empty()
                    && !kw_set.contains(name)
                    && seen.insert((None, name.to_owned(), EdgeKind::References, line))
                {
                    refs.push(ExtractedRef {
                        from_key: from_key.to_owned(),
                        target_name: name.to_owned(),
                        receiver: None,
                        edge_kind: EdgeKind::References,
                        line,
                        col: 0,
                        flags: EdgeFlags::empty(),
                    });
                }
            }
            _ => {}
        }
        let mut cursor = cur.walk();
        let children: Vec<_> = cur.named_children(&mut cursor).collect();
        for ch in children.into_iter().rev() {
            stack.push(ch);
        }
    }
}

fn spock_param_arity(node: crate::tree::Node<'_>) -> u16 {
    let Some(params) = node.child_by_field_name("parameters") else {
        return 0;
    };
    let mut cursor = params.walk();
    let count = params
        .named_children(&mut cursor)
        .filter(|c| matches!(c.kind(), "parameter" | "self_parameter"))
        .count();
    u16::try_from(count).unwrap_or(0)
}

#[allow(clippy::too_many_arguments)]
fn spock_extract_item(
    src: &str,
    rel_path: &str,
    file_key: &str,
    item: crate::tree::Node<'_>,
    parent_impl: Option<&str>,
    kw_set: &HashSet<&str>,
    ids: &mut NodeIdAllocator,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
    facts: &mut FileFacts,
) {
    let kind = item.kind();
    let line_no = start_line(item);
    let span = node_span(item);
    let doc = leading_doc_comment(src, item, &["///", "//!", "//"]);

    match kind {
        "use_declaration" => {
            let path_node = item
                .child_by_field_name("path")
                .or_else(|| {
                    let mut c = item.walk();
                    item.named_children(&mut c)
                        .find(|n| n.kind() == "module_path")
                });
            if let Some(pn) = path_node {
                let raw_path = node_text(src, pn).trim().to_owned();
                let alias = item
                    .child_by_field_name("alias")
                    .map(|n| node_text(src, n).trim().to_owned())
                    .filter(|s| !s.is_empty());
                let mut imported_names = Vec::new();
                if let Some(targets) = item.child_by_field_name("targets") {
                    let mut c = targets.walk();
                    for ch in targets.named_children(&mut c) {
                        let t = node_text(src, ch).trim();
                        if !t.is_empty() {
                            imported_names.push(t.to_owned());
                        }
                    }
                }
                if !raw_path.is_empty() {
                    facts.imports.push(ImportFact {
                        module_path: raw_path.clone(),
                        imported_names,
                        alias,
                        is_default: true,
                        line: line_no,
                    });
                    refs.push(ExtractedRef {
                        from_key: file_key.to_owned(),
                        target_name: raw_path,
                        receiver: None,
                        edge_kind: EdgeKind::Imports,
                        line: line_no,
                        col: 0,
                        flags: EdgeFlags::empty(),
                    });
                }
            }
        }
        "const_declaration" => {
            if let Some(name_node) = item.child_by_field_name("name") {
                let name = node_text(src, name_node).trim().to_owned();
                if !name.is_empty() {
                    let key = ids.generate(rel_path, "constant", &name, line_no, 0);
                    nodes.push(ExtractedNode {
                        local_key: key,
                        kind: NodeKind::Constant,
                        name: name.clone(),
                        qualified_name: name,
                        signature: Some(first_line_sig(src, item)),
                        docstring: doc,
                        span,
                        arity: 0,
                        is_exported: true,
                        is_test: false,
                        validated_must: false,
                        validated_may: false,
                        macro_heavy: false,
                        parent_key: Some(file_key.to_owned()),
                        decorators: Vec::new(),
                        metadata_json: None,
                    });
                }
            }
        }
        "struct_declaration" => {
            if let Some(name_node) = item.child_by_field_name("name") {
                let name = node_text(src, name_node).trim().to_owned();
                if !name.is_empty() {
                    let skey = ids.generate(rel_path, "struct", &name, line_no, 0);
                    nodes.push(ExtractedNode {
                        local_key: skey.clone(),
                        kind: NodeKind::Struct,
                        name: name.clone(),
                        qualified_name: name.clone(),
                        signature: Some(first_line_sig(src, item)),
                        docstring: doc,
                        span,
                        arity: 0,
                        is_exported: true,
                        is_test: false,
                        validated_must: false,
                        validated_may: false,
                        macro_heavy: false,
                        parent_key: Some(file_key.to_owned()),
                        decorators: Vec::new(),
                        metadata_json: None,
                    });
                    if let Some(body) = item.child_by_field_name("body") {
                        let mut c = body.walk();
                        for field in body.named_children(&mut c) {
                            if field.kind() == "field_declaration"
                                && let Some(fn_node) = field.child_by_field_name("name")
                            {
                                let fname = node_text(src, fn_node).trim().to_owned();
                                if !fname.is_empty() {
                                    let fline = start_line(field);
                                    let fkey = ids.generate(
                                        rel_path,
                                        "field",
                                        &format!("{name}.{fname}"),
                                        fline,
                                        0,
                                    );
                                    nodes.push(ExtractedNode {
                                        local_key: fkey,
                                        kind: NodeKind::Field,
                                        name: fname.clone(),
                                        qualified_name: format!("{name}.{fname}"),
                                        signature: Some(first_line_sig(src, field)),
                                        docstring: None,
                                        span: node_span(field),
                                        arity: 0,
                                        is_exported: true,
                                        is_test: false,
                                        validated_must: false,
                                        validated_may: false,
                                        macro_heavy: false,
                                        parent_key: Some(skey.clone()),
                                        decorators: Vec::new(),
                                        metadata_json: None,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        "type_declaration" => {
            if let Some(name_node) = item.child_by_field_name("name") {
                let name = node_text(src, name_node).trim().to_owned();
                if !name.is_empty() {
                    let variants_node = item.child_by_field_name("variants");
                    let is_enum = variants_node.is_some();
                    let (nk, kstr) = if is_enum {
                        (NodeKind::Enum, "enum")
                    } else {
                        (NodeKind::TypeAlias, "type_alias")
                    };
                    let tkey = ids.generate(rel_path, kstr, &name, line_no, 0);
                    nodes.push(ExtractedNode {
                        local_key: tkey.clone(),
                        kind: nk,
                        name: name.clone(),
                        qualified_name: name.clone(),
                        signature: Some(first_line_sig(src, item)),
                        docstring: doc,
                        span,
                        arity: 0,
                        is_exported: true,
                        is_test: false,
                        validated_must: false,
                        validated_may: false,
                        macro_heavy: false,
                        parent_key: Some(file_key.to_owned()),
                        decorators: Vec::new(),
                        metadata_json: None,
                    });
                    if let Some(vlist) = variants_node {
                        let mut c = vlist.walk();
                        for v in vlist.named_children(&mut c) {
                            if v.kind() == "constructor_declaration"
                                && let Some(vn_node) = v.child_by_field_name("name")
                            {
                                let vname = node_text(src, vn_node).trim().to_owned();
                                if !vname.is_empty() {
                                    let vline = start_line(v);
                                    let vkey = ids.generate(
                                        rel_path,
                                        "enum_member",
                                        &format!("{name}::{vname}"),
                                        vline,
                                        0,
                                    );
                                    nodes.push(ExtractedNode {
                                        local_key: vkey,
                                        kind: NodeKind::EnumMember,
                                        name: vname.clone(),
                                        qualified_name: format!("{name}::{vname}"),
                                        signature: Some(first_line_sig(src, v)),
                                        docstring: None,
                                        span: node_span(v),
                                        arity: 0,
                                        is_exported: true,
                                        is_test: false,
                                        validated_must: false,
                                        validated_may: false,
                                        macro_heavy: false,
                                        parent_key: Some(tkey.clone()),
                                        decorators: Vec::new(),
                                        metadata_json: None,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        "trait_declaration" => {
            if let Some(name_node) = item.child_by_field_name("name") {
                let name = node_text(src, name_node).trim().to_owned();
                if !name.is_empty() {
                    let tkey = ids.generate(rel_path, "trait", &name, line_no, 0);
                    nodes.push(ExtractedNode {
                        local_key: tkey.clone(),
                        kind: NodeKind::Trait,
                        name: name.clone(),
                        qualified_name: name.clone(),
                        signature: Some(first_line_sig(src, item)),
                        docstring: doc,
                        span,
                        arity: 0,
                        is_exported: true,
                        is_test: false,
                        validated_must: false,
                        validated_may: false,
                        macro_heavy: false,
                        parent_key: Some(file_key.to_owned()),
                        decorators: Vec::new(),
                        metadata_json: None,
                    });
                    if let Some(body) = item.child_by_field_name("body") {
                        let mut c = body.walk();
                        for child in body.named_children(&mut c) {
                            if child.kind() == "trait_method_signature"
                                && let Some(mn) = child.child_by_field_name("name")
                            {
                                let mname = node_text(src, mn).trim().to_owned();
                                if !mname.is_empty() {
                                    let mline = start_line(child);
                                    let mkey = ids.generate(
                                        rel_path,
                                        "method",
                                        &format!("{name}::{mname}"),
                                        mline,
                                        0,
                                    );
                                    nodes.push(ExtractedNode {
                                        local_key: mkey,
                                        kind: NodeKind::Method,
                                        name: mname.clone(),
                                        qualified_name: format!("{name}::{mname}"),
                                        signature: Some(first_line_sig(src, child)),
                                        docstring: None,
                                        span: node_span(child),
                                        arity: spock_param_arity(child),
                                        is_exported: true,
                                        is_test: false,
                                        validated_must: false,
                                        validated_may: false,
                                        macro_heavy: false,
                                        parent_key: Some(tkey.clone()),
                                        decorators: Vec::new(),
                                        metadata_json: None,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        "impl_declaration" => {
            let target_type = item
                .child_by_field_name("type")
                .map(|n| node_text(src, n).trim().to_owned())
                .filter(|s| !s.is_empty());
            let trait_name = item
                .child_by_field_name("trait")
                .map(|n| node_text(src, n).trim().to_owned())
                .filter(|s| !s.is_empty());
            if let (Some(tt), Some(tr)) = (&target_type, &trait_name) {
                refs.push(ExtractedRef {
                    from_key: file_key.to_owned(),
                    target_name: tr.clone(),
                    receiver: Some(tt.clone()),
                    edge_kind: EdgeKind::Implements,
                    line: line_no,
                    col: 0,
                    flags: EdgeFlags::empty(),
                });
            }
            if let Some(body) = item.child_by_field_name("body") {
                let mut c = body.walk();
                for member in body.named_children(&mut c) {
                    spock_extract_item(
                        src,
                        rel_path,
                        file_key,
                        member,
                        target_type.as_deref(),
                        kw_set,
                        ids,
                        nodes,
                        refs,
                        facts,
                    );
                }
            }
        }
        "function_declaration" | "action_declaration" | "actor_action_declaration" => {
            let is_action = kind != "function_declaration";
            if let Some(name_node) = item.child_by_field_name("name") {
                let name = node_text(src, name_node).trim().to_owned();
                if !name.is_empty() {
                    let (nk, kstr, qname) = if let Some(imp) = parent_impl {
                        (NodeKind::Method, "method", format!("{imp}::{name}"))
                    } else {
                        (NodeKind::Function, "function", name.clone())
                    };
                    let fkey = ids.generate(rel_path, kstr, &qname, line_no, 0);
                    let decorators = if is_action {
                        vec!["action".to_owned()]
                    } else {
                        Vec::new()
                    };
                    nodes.push(ExtractedNode {
                        local_key: fkey.clone(),
                        kind: nk,
                        name,
                        qualified_name: qname,
                        signature: Some(first_line_sig(src, item)),
                        docstring: doc,
                        span,
                        arity: spock_param_arity(item),
                        is_exported: true,
                        is_test: false,
                        validated_must: false,
                        validated_may: false,
                        macro_heavy: false,
                        parent_key: Some(file_key.to_owned()),
                        decorators,
                        metadata_json: None,
                    });
                    if let Some(body) = item.child_by_field_name("body") {
                        let mut seen = HashSet::new();
                        spock_collect_refs(src, body, &fkey, kw_set, refs, &mut seen);
                    }
                }
            }
        }
        "model_declaration" | "spec_declaration" | "actor_declaration" => {
            let dec = match kind {
                "model_declaration" => "spock_model",
                "spec_declaration" => "spock_spec",
                _ => "spock_actor",
            };
            if let Some(name_node) = item.child_by_field_name("name") {
                let name = node_text(src, name_node).trim().to_owned();
                if !name.is_empty() {
                    let mkey = ids.generate(rel_path, "module", &name, line_no, 0);
                    nodes.push(ExtractedNode {
                        local_key: mkey.clone(),
                        kind: NodeKind::Module,
                        name: name.clone(),
                        qualified_name: name.clone(),
                        signature: Some(first_line_sig(src, item)),
                        docstring: doc,
                        span,
                        arity: 0,
                        is_exported: true,
                        is_test: false,
                        validated_must: false,
                        validated_may: false,
                        macro_heavy: false,
                        parent_key: Some(file_key.to_owned()),
                        decorators: vec![dec.to_owned()],
                        metadata_json: None,
                    });
                    if kind == "actor_declaration" {
                        if let Some(body) = item.child_by_field_name("body") {
                            let mut c = body.walk();
                            for member in body.named_children(&mut c) {
                                if member.kind() == "actor_action_declaration" {
                                    spock_extract_item(
                                        src,
                                        rel_path,
                                        &mkey,
                                        member,
                                        Some(&name),
                                        kw_set,
                                        ids,
                                        nodes,
                                        refs,
                                        facts,
                                    );
                                }
                            }
                        }
                    }
                    let mut seen = HashSet::new();
                    if let Some(body) = item.child_by_field_name("body") {
                        spock_collect_refs(src, body, &mkey, kw_set, refs, &mut seen);
                    }
                }
            }
        }
        "ERROR" => {
            let mut c = item.walk();
            for ch in item.named_children(&mut c) {
                spock_extract_item(
                    src,
                    rel_path,
                    file_key,
                    ch,
                    parent_impl,
                    kw_set,
                    ids,
                    nodes,
                    refs,
                    facts,
                );
            }
        }
        _ => {}
    }
}

fn extract_spock_tree(
    rel_path: &str,
    text: &str,
    content_hash: [u8; 32],
    root: crate::tree::Node<'_>,
) -> ExtractedFile {
    let line_count = u32::try_from(text.lines().count().max(1)).unwrap_or(u32::MAX);
    let file_key = file_node_id(rel_path);
    let kw_set: HashSet<&str> = SPOCK_KEYWORDS.iter().copied().collect();
    let mut ids = NodeIdAllocator::default();
    let mut nodes = vec![make_file_node(rel_path, line_count)];
    let mut refs = Vec::new();
    let mut facts = FileFacts::new(FileId::INVALID, rel_path, "spock");

    let mut cursor = root.walk();
    for item in root.named_children(&mut cursor) {
        spock_extract_item(
            text,
            rel_path,
            &file_key,
            item,
            None,
            &kw_set,
            &mut ids,
            &mut nodes,
            &mut refs,
            &mut facts,
        );
    }

    ExtractedFile {
        rel_path: rel_path.to_owned(),
        language: "spock".to_owned(),
        content_hash,
        nodes,
        refs,
        file_facts: facts,
        warnings: Vec::new(),
    }
}

// ----------------------------------------------------------------------------
// TLA+ & PlusCal CST walker
// ----------------------------------------------------------------------------

fn tla_collect_refs(
    src: &str,
    node: crate::tree::Node<'_>,
    from_key: &str,
    kw_set: &HashSet<&str>,
    refs: &mut Vec<ExtractedRef>,
    seen: &mut HashSet<(String, EdgeKind, u32)>,
) {
    let mut stack = vec![node];
    while let Some(cur) = stack.pop() {
        let kind = cur.kind();
        if matches!(kind, "comment" | "block_comment" | "string") {
            continue;
        }
        let line = start_line(cur);
        match kind {
            "bound_op" | "bound_nonfix_op" | "pcal_proc_call" | "pcal_macro_call" => {
                let target_node = cur
                    .child_by_field_name("name")
                    .or_else(|| cur.child_by_field_name("symbol"))
                    .or_else(|| cur.named_child(0));
                if let Some(tn) = target_node {
                    let name = node_text(src, tn).trim();
                    if !name.is_empty()
                        && is_ident_start(name.chars().next().unwrap_or(' '))
                        && !kw_set.contains(name)
                        && seen.insert((name.to_owned(), EdgeKind::Calls, line))
                    {
                        refs.push(ExtractedRef {
                            from_key: from_key.to_owned(),
                            target_name: name.to_owned(),
                            receiver: None,
                            edge_kind: EdgeKind::Calls,
                            line,
                            col: 0,
                            flags: EdgeFlags::empty(),
                        });
                    }
                }
            }
            "identifier_ref" | "identifier" => {
                let name = node_text(src, cur).trim();
                if !name.is_empty()
                    && !kw_set.contains(name)
                    && seen.insert((name.to_owned(), EdgeKind::References, line))
                {
                    refs.push(ExtractedRef {
                        from_key: from_key.to_owned(),
                        target_name: name.to_owned(),
                        receiver: None,
                        edge_kind: EdgeKind::References,
                        line,
                        col: 0,
                        flags: EdgeFlags::empty(),
                    });
                }
            }
            _ => {}
        }
        let mut c = cur.walk();
        let children: Vec<_> = cur.named_children(&mut c).collect();
        for ch in children.into_iter().rev() {
            stack.push(ch);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn tla_walk_node(
    src: &str,
    rel_path: &str,
    file_key: &str,
    node: crate::tree::Node<'_>,
    module_name: &mut Option<String>,
    is_local: bool,
    kw_set: &HashSet<&str>,
    ids: &mut NodeIdAllocator,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
    facts: &mut FileFacts,
) {
    let kind = node.kind();
    let line_no = start_line(node);
    let span = node_span(node);

    match kind {
        "module" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = node_text(src, name_node).trim().to_owned();
                if !name.is_empty() {
                    let mkey = ids.generate(rel_path, "module", &name, line_no, 0);
                    nodes.push(ExtractedNode {
                        local_key: mkey,
                        kind: NodeKind::Module,
                        name: name.clone(),
                        qualified_name: name.clone(),
                        signature: Some(format!("MODULE {name}")),
                        docstring: None,
                        span,
                        arity: 0,
                        is_exported: true,
                        is_test: false,
                        validated_must: false,
                        validated_may: false,
                        macro_heavy: false,
                        parent_key: Some(file_key.to_owned()),
                        decorators: Vec::new(),
                        metadata_json: None,
                    });
                    refs.push(ExtractedRef {
                        from_key: file_key.to_owned(),
                        target_name: name.clone(),
                        receiver: None,
                        edge_kind: EdgeKind::Contains,
                        line: line_no,
                        col: 0,
                        flags: EdgeFlags::empty(),
                    });
                    *module_name = Some(name);
                }
            }
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                tla_walk_node(
                    src,
                    rel_path,
                    file_key,
                    ch,
                    module_name,
                    false,
                    kw_set,
                    ids,
                    nodes,
                    refs,
                    facts,
                );
            }
        }
        "local_definition" => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                tla_walk_node(
                    src,
                    rel_path,
                    file_key,
                    ch,
                    module_name,
                    true,
                    kw_set,
                    ids,
                    nodes,
                    refs,
                    facts,
                );
            }
        }
        "extends" => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                if ch.kind() == "identifier_ref" || ch.kind() == "identifier" {
                    let mod_name = node_text(src, ch).trim().to_owned();
                    if !mod_name.is_empty() {
                        facts.imports.push(ImportFact {
                            module_path: mod_name.clone(),
                            imported_names: Vec::new(),
                            alias: None,
                            is_default: true,
                            line: line_no,
                        });
                        refs.push(ExtractedRef {
                            from_key: file_key.to_owned(),
                            target_name: mod_name,
                            receiver: None,
                            edge_kind: EdgeKind::Imports,
                            line: line_no,
                            col: 0,
                            flags: EdgeFlags::empty(),
                        });
                    }
                }
            }
        }
        "instance" => {
            let mut c = node.walk();
            if let Some(mod_node) = node
                .named_children(&mut c)
                .find(|ch| ch.kind() == "identifier_ref" || ch.kind() == "identifier")
            {
                let mod_name = node_text(src, mod_node).trim().to_owned();
                if !mod_name.is_empty() {
                    facts.imports.push(ImportFact {
                        module_path: mod_name.clone(),
                        imported_names: Vec::new(),
                        alias: None,
                        is_default: true,
                        line: line_no,
                    });
                    refs.push(ExtractedRef {
                        from_key: file_key.to_owned(),
                        target_name: mod_name,
                        receiver: None,
                        edge_kind: EdgeKind::Imports,
                        line: line_no,
                        col: 0,
                        flags: EdgeFlags::empty(),
                    });
                }
            }
        }
        "module_definition" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = node_text(src, name_node).trim().to_owned();
                if !name.is_empty() {
                    let key = ids.generate(rel_path, "module", &name, line_no, 0);
                    nodes.push(ExtractedNode {
                        local_key: key,
                        kind: NodeKind::Module,
                        name: name.clone(),
                        qualified_name: name,
                        signature: Some(first_line_sig(src, node)),
                        docstring: None,
                        span,
                        arity: 0,
                        is_exported: !is_local,
                        is_test: false,
                        validated_must: false,
                        validated_may: false,
                        macro_heavy: false,
                        parent_key: Some(file_key.to_owned()),
                        decorators: vec!["instance".to_owned()],
                        metadata_json: None,
                    });
                }
            }
            if let Some(def) = node.child_by_field_name("definition") {
                tla_walk_node(
                    src,
                    rel_path,
                    file_key,
                    def,
                    module_name,
                    is_local,
                    kw_set,
                    ids,
                    nodes,
                    refs,
                    facts,
                );
            }
        }
        "constant_declaration" | "variable_declaration" => {
            let (nk, kstr) = if kind == "constant_declaration" {
                (NodeKind::Constant, "constant")
            } else {
                (NodeKind::Variable, "variable")
            };
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                let name = if ch.kind() == "identifier" {
                    node_text(src, ch).trim().to_owned()
                } else if ch.kind() == "operator_declaration" {
                    ch.child_by_field_name("name")
                        .map(|n| node_text(src, n).trim().to_owned())
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                if !name.is_empty() {
                    let qname = module_name
                        .as_deref()
                        .map_or_else(|| name.clone(), |m| format!("{m}.{name}"));
                    let cline = start_line(ch);
                    let key = ids.generate(rel_path, kstr, &qname, cline, 0);
                    nodes.push(ExtractedNode {
                        local_key: key,
                        kind: nk,
                        name,
                        qualified_name: qname,
                        signature: Some(first_line_sig(src, node)),
                        docstring: None,
                        span: node_span(ch),
                        arity: 0,
                        is_exported: true,
                        is_test: false,
                        validated_must: false,
                        validated_may: false,
                        macro_heavy: false,
                        parent_key: Some(file_key.to_owned()),
                        decorators: Vec::new(),
                        metadata_json: None,
                    });
                }
            }
        }
        "operator_definition" | "function_definition" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = node_text(src, name_node).trim().to_owned();
                if !name.is_empty() {
                    let mut c = node.walk();
                    let arity = u16::try_from(
                        node.children_by_field_name("parameter", &mut c)
                            .filter(|p| p.is_named())
                            .count(),
                    )
                    .unwrap_or(0);
                    let qname = module_name
                        .as_deref()
                        .map_or_else(|| name.clone(), |m| format!("{m}.{name}"));
                    let doc = leading_doc_comment(src, node, &["\\*", "(*"]);
                    let key = ids.generate(rel_path, "function", &qname, line_no, 0);
                    nodes.push(ExtractedNode {
                        local_key: key.clone(),
                        kind: NodeKind::Function,
                        name,
                        qualified_name: qname,
                        signature: Some(first_line_sig(src, node)),
                        docstring: doc,
                        span,
                        arity,
                        is_exported: !is_local,
                        is_test: false,
                        validated_must: false,
                        validated_may: false,
                        macro_heavy: false,
                        parent_key: Some(file_key.to_owned()),
                        decorators: Vec::new(),
                        metadata_json: None,
                    });
                    if let Some(def) = node.child_by_field_name("definition") {
                        let mut seen = HashSet::new();
                        tla_collect_refs(src, def, &key, kw_set, refs, &mut seen);
                    }
                }
            }
        }
        "theorem" | "assumption" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(src, n).trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("{kind}_{line_no}"));
            let qname = module_name
                .as_deref()
                .map_or_else(|| name.clone(), |m| format!("{m}.{name}"));
            let key = ids.generate(rel_path, "function", &qname, line_no, 0);
            nodes.push(ExtractedNode {
                local_key: key.clone(),
                kind: NodeKind::Function,
                name,
                qualified_name: qname,
                signature: Some(first_line_sig(src, node)),
                docstring: None,
                span,
                arity: 0,
                is_exported: true,
                is_test: false,
                validated_must: false,
                validated_may: false,
                macro_heavy: false,
                parent_key: Some(file_key.to_owned()),
                decorators: vec![kind.to_owned()],
                metadata_json: None,
            });
            let mut seen = HashSet::new();
            tla_collect_refs(src, node, &key, kw_set, refs, &mut seen);
        }
        "pcal_algorithm" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(src, n).trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("algorithm_{line_no}"));
            let key = ids.generate(rel_path, "module", &name, line_no, 0);
            nodes.push(ExtractedNode {
                local_key: key,
                kind: NodeKind::Module,
                name: name.clone(),
                qualified_name: name,
                signature: Some(first_line_sig(src, node)),
                docstring: None,
                span,
                arity: 0,
                is_exported: true,
                is_test: false,
                validated_must: false,
                validated_may: false,
                macro_heavy: false,
                parent_key: Some(file_key.to_owned()),
                decorators: vec!["pluscal".to_owned()],
                metadata_json: None,
            });
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                tla_walk_node(
                    src,
                    rel_path,
                    file_key,
                    ch,
                    module_name,
                    false,
                    kw_set,
                    ids,
                    nodes,
                    refs,
                    facts,
                );
            }
        }
        "pcal_process" | "pcal_procedure" | "pcal_macro" => {
            let decl_node = if kind == "pcal_macro" {
                let mut c = node.walk();
                node.named_children(&mut c)
                    .find(|ch| ch.kind() == "pcal_macro_decl")
            } else if kind == "pcal_procedure" {
                let mut c = node.walk();
                node.named_children(&mut c)
                    .find(|ch| ch.kind() == "pcal_proc_decl")
            } else {
                None
            };
            let name = decl_node
                .and_then(|d| d.child_by_field_name("name"))
                .or_else(|| node.child_by_field_name("name"))
                .or_else(|| {
                    let mut c = node.walk();
                    node.named_children(&mut c)
                        .find(|ch| ch.kind() == "identifier")
                })
                .map(|n| node_text(src, n).trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("{kind}_{line_no}"));
            let arity = decl_node
                .map(|d| {
                    let mut c = d.walk();
                    u16::try_from(
                        d.children_by_field_name("parameter", &mut c)
                            .filter(|p| p.is_named())
                            .count(),
                    )
                    .unwrap_or(0)
                })
                .unwrap_or(0);
            let key = ids.generate(rel_path, "function", &name, line_no, 0);
            nodes.push(ExtractedNode {
                local_key: key.clone(),
                kind: NodeKind::Function,
                name: name.clone(),
                qualified_name: name,
                signature: Some(first_line_sig(src, node)),
                docstring: None,
                span,
                arity,
                is_exported: true,
                is_test: false,
                validated_must: false,
                validated_may: false,
                macro_heavy: false,
                parent_key: Some(file_key.to_owned()),
                decorators: vec![kind.to_owned()],
                metadata_json: None,
            });
            let mut seen = HashSet::new();
            tla_collect_refs(src, node, &key, kw_set, refs, &mut seen);
        }
        "pcal_var_decl" | "pcal_proc_var_decl" => {
            let mut c = node.walk();
            if let Some(id_node) = node
                .named_children(&mut c)
                .find(|ch| ch.kind() == "identifier")
            {
                let name = node_text(src, id_node).trim().to_owned();
                if !name.is_empty() {
                    let key = ids.generate(rel_path, "variable", &name, line_no, 0);
                    nodes.push(ExtractedNode {
                        local_key: key,
                        kind: NodeKind::Variable,
                        name: name.clone(),
                        qualified_name: name,
                        signature: Some(first_line_sig(src, node)),
                        docstring: None,
                        span,
                        arity: 0,
                        is_exported: false,
                        is_test: false,
                        validated_must: false,
                        validated_may: false,
                        macro_heavy: false,
                        parent_key: Some(file_key.to_owned()),
                        decorators: vec!["pluscal".to_owned()],
                        metadata_json: None,
                    });
                }
            }
        }
        "source_file" | "block_comment" | "pcal_definitions" | "pcal_var_decls"
        | "pcal_proc_var_decls" | "ERROR" => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                tla_walk_node(
                    src,
                    rel_path,
                    file_key,
                    ch,
                    module_name,
                    is_local,
                    kw_set,
                    ids,
                    nodes,
                    refs,
                    facts,
                );
            }
        }
        _ => {}
    }
}

fn extract_tla_tree(
    rel_path: &str,
    text: &str,
    content_hash: [u8; 32],
    root: crate::tree::Node<'_>,
) -> ExtractedFile {
    let line_count = u32::try_from(text.lines().count().max(1)).unwrap_or(u32::MAX);
    let file_key = file_node_id(rel_path);
    let kw_set: HashSet<&str> = TLA_KEYWORDS.iter().copied().collect();
    let mut ids = NodeIdAllocator::default();
    let mut nodes = vec![make_file_node(rel_path, line_count)];
    let mut refs = Vec::new();
    let mut facts = FileFacts::new(FileId::INVALID, rel_path, "tla");
    let mut module_name = None;

    tla_walk_node(
        text,
        rel_path,
        &file_key,
        root,
        &mut module_name,
        false,
        &kw_set,
        &mut ids,
        &mut nodes,
        &mut refs,
        &mut facts,
    );

    ExtractedFile {
        rel_path: rel_path.to_owned(),
        language: "tla".to_owned(),
        content_hash,
        nodes,
        refs,
        file_facts: facts,
        warnings: Vec::new(),
    }
}

// ----------------------------------------------------------------------------
// Lean 4 CST walker (recurses into `ERROR` nodes for partial macro trees)
// ----------------------------------------------------------------------------

fn lean_collect_refs(
    src: &str,
    node: crate::tree::Node<'_>,
    from_key: &str,
    self_name: &str,
    kw_set: &HashSet<&str>,
    refs: &mut Vec<ExtractedRef>,
    seen: &mut HashSet<(String, EdgeKind, u32)>,
) {
    let mut stack = vec![node];
    while let Some(cur) = stack.pop() {
        let kind = cur.kind();
        if matches!(kind, "comment" | "doc_comment" | "string") {
            continue;
        }
        let line = start_line(cur);
        if kind == "identifier" {
            let name = node_text(src, cur).trim();
            if !name.is_empty()
                && name != self_name
                && !kw_set.contains(name)
                && seen.insert((name.to_owned(), EdgeKind::References, line))
            {
                refs.push(ExtractedRef {
                    from_key: from_key.to_owned(),
                    target_name: name.to_owned(),
                    receiver: None,
                    edge_kind: EdgeKind::References,
                    line,
                    col: 0,
                    flags: EdgeFlags::empty(),
                });
            }
            continue;
        }
        let mut c = cur.walk();
        let children: Vec<_> = cur.named_children(&mut c).collect();
        for ch in children.into_iter().rev() {
            stack.push(ch);
        }
    }
}

fn lean_is_private(src: &str, node: crate::tree::Node<'_>) -> bool {
    let mut c = node.walk();
    if let Some(mods) = node
        .named_children(&mut c)
        .find(|ch| ch.kind() == "decl_modifiers")
    {
        return node_text(src, mods).contains("private");
    }
    false
}

fn lean_extract_type_head(src: &str, type_node: crate::tree::Node<'_>) -> Option<String> {
    match type_node.kind() {
        "identifier" | "name" => {
            let t = node_text(src, type_node).trim();
            (!t.is_empty()).then(|| t.to_owned())
        }
        "app" => type_node
            .child_by_field_name("fn")
            .and_then(|f| lean_extract_type_head(src, f)),
        _ => {
            let mut c = type_node.walk();
            type_node
                .named_children(&mut c)
                .next()
                .and_then(|ch| lean_extract_type_head(src, ch))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn lean_walk_node(
    src: &str,
    rel_path: &str,
    file_key: &str,
    node: crate::tree::Node<'_>,
    ns_stack: &mut Vec<String>,
    kw_set: &HashSet<&str>,
    ids: &mut NodeIdAllocator,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
    facts: &mut FileFacts,
) {
    lean_walk_node_inner(
        src,
        rel_path,
        file_key,
        node,
        ns_stack,
        kw_set,
        ids,
        nodes,
        refs,
        facts,
        false,
        None,
    );
}

#[allow(clippy::too_many_arguments)]
fn lean_walk_node_inner(
    src: &str,
    rel_path: &str,
    file_key: &str,
    node: crate::tree::Node<'_>,
    ns_stack: &mut Vec<String>,
    kw_set: &HashSet<&str>,
    ids: &mut NodeIdAllocator,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
    facts: &mut FileFacts,
    inherited_private: bool,
    inherited_doc: Option<String>,
) {
    let kind = node.kind();
    let line_no = start_line(node);
    let span = node_span(node);

    match kind {
        "declaration" => {
            let is_private = inherited_private || lean_is_private(src, node);
            let doc = inherited_doc
                .or_else(|| leading_doc_comment(src, node, &["/--", "/-!"]));
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                if ch.kind() == "decl_modifiers" || ch.kind() == "attributes" {
                    continue;
                }
                lean_walk_node_inner(
                    src,
                    rel_path,
                    file_key,
                    ch,
                    ns_stack,
                    kw_set,
                    ids,
                    nodes,
                    refs,
                    facts,
                    is_private,
                    doc.clone(),
                );
            }
        }
        "import" => {
            let mut c = node.walk();
            if let Some(mod_node) = node
                .child_by_field_name("name")
                .or_else(|| node.child_by_field_name("module"))
                .or_else(|| node.named_children(&mut c).find(|ch| ch.kind() == "identifier"))
            {
                let mod_path = node_text(src, mod_node).trim().to_owned();
                if !mod_path.is_empty() {
                    facts.imports.push(ImportFact {
                        module_path: mod_path.clone(),
                        imported_names: Vec::new(),
                        alias: None,
                        is_default: true,
                        line: line_no,
                    });
                    refs.push(ExtractedRef {
                        from_key: file_key.to_owned(),
                        target_name: mod_path,
                        receiver: None,
                        edge_kind: EdgeKind::Imports,
                        line: line_no,
                        col: 0,
                        flags: EdgeFlags::empty(),
                    });
                }
            }
        }
        "open" => {
            let mut emitted = false;
            let mut c = node.walk();
            for ch in node.children_by_field_name("namespace", &mut c) {
                let txt = node_text(src, ch).trim();
                if !txt.is_empty() {
                    facts.imports.push(ImportFact {
                        module_path: txt.to_owned(),
                        imported_names: Vec::new(),
                        alias: None,
                        is_default: false,
                        line: line_no,
                    });
                    emitted = true;
                }
            }
            if !emitted {
                let mut c2 = node.walk();
                for ch in node.named_children(&mut c2) {
                    let txt = node_text(src, ch).trim();
                    if !txt.is_empty()
                        && txt != "in"
                        && txt != "scoped"
                        && (ch.kind() == "identifier" || ch.kind() == "name")
                    {
                        facts.imports.push(ImportFact {
                            module_path: txt.to_owned(),
                            imported_names: Vec::new(),
                            alias: None,
                            is_default: false,
                            line: line_no,
                        });
                    }
                }
            }
        }
        "namespace" | "section" => {
            let ns = node
                .child_by_field_name("name")
                .or_else(|| {
                    let mut c = node.walk();
                    node.named_children(&mut c)
                        .find(|ch| ch.kind() == "identifier")
                })
                .map(|n| node_text(src, n).trim().to_owned())
                .unwrap_or_default();
            if !ns.is_empty() {
                ns_stack.push(ns.clone());
                let qname = ns_stack.join(".");
                if kind == "namespace" {
                    let key = ids.generate(rel_path, "namespace", &qname, line_no, 0);
                    nodes.push(ExtractedNode {
                        local_key: key,
                        kind: NodeKind::Namespace,
                        name: ns,
                        qualified_name: qname,
                        signature: Some(first_line_sig(src, node)),
                        docstring: None,
                        span,
                        arity: 0,
                        is_exported: true,
                        is_test: false,
                        validated_must: false,
                        validated_may: false,
                        macro_heavy: false,
                        parent_key: Some(file_key.to_owned()),
                        decorators: Vec::new(),
                        metadata_json: None,
                    });
                }
            }
        }
        "end" => {
            ns_stack.pop();
        }
        "def" | "abbrev" | "theorem" | "axiom" | "opaque" | "constant" | "macro_cmd"
        | "elab_rules_cmd" | "syntax_cmd" | "notation_decl_cmd" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(src, n).trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    let mut c = node.walk();
                    node.named_children(&mut c)
                        .find(|ch| ch.kind() == "identifier")
                        .map(|n| node_text(src, n).trim().to_owned())
                        .unwrap_or_default()
                });
            if !name.is_empty() {
                let qname = if ns_stack.is_empty() {
                    name.clone()
                } else {
                    format!("{}.{name}", ns_stack.join("."))
                };
                let is_private = inherited_private || lean_is_private(src, node);
                let doc = inherited_doc
                    .or_else(|| leading_doc_comment(src, node, &["/--", "/-!"]));
                let sig = first_line_sig(src, node);
                let decorator = match kind {
                    "theorem" => {
                        if sig.starts_with("lemma ") {
                            vec!["lemma".to_owned()]
                        } else {
                            vec!["theorem".to_owned()]
                        }
                    }
                    "abbrev" => vec!["abbrev".to_owned()],
                    "def" => {
                        if sig.starts_with("abbrev ") {
                            vec!["abbrev".to_owned()]
                        } else {
                            Vec::new()
                        }
                    }
                    _ => vec![kind.trim_end_matches("_cmd").to_owned()],
                };
                let key = ids.generate(rel_path, "function", &qname, line_no, 0);
                nodes.push(ExtractedNode {
                    local_key: key.clone(),
                    kind: NodeKind::Function,
                    name: name.clone(),
                    qualified_name: qname,
                    signature: Some(sig),
                    docstring: doc,
                    span,
                    arity: 0,
                    is_exported: !is_private,
                    is_test: false,
                    validated_must: false,
                    validated_may: false,
                    macro_heavy: false,
                    parent_key: Some(file_key.to_owned()),
                    decorators: decorator,
                    metadata_json: None,
                });
                let mut seen = HashSet::new();
                lean_collect_refs(src, node, &key, &name, kw_set, refs, &mut seen);
            }
        }
        "structure" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(src, n).trim().to_owned())
                .unwrap_or_default();
            if !name.is_empty() {
                let qname = if ns_stack.is_empty() {
                    name.clone()
                } else {
                    format!("{}.{name}", ns_stack.join("."))
                };
                let is_class = first_line_sig(src, node).contains("class ");
                let (nk, kstr) = if is_class {
                    (NodeKind::Trait, "trait")
                } else {
                    (NodeKind::Struct, "struct")
                };
                let is_private = inherited_private || lean_is_private(src, node);
                let doc = inherited_doc
                    .or_else(|| leading_doc_comment(src, node, &["/--", "/-!"]));
                let skey = ids.generate(rel_path, kstr, &qname, line_no, 0);
                nodes.push(ExtractedNode {
                    local_key: skey.clone(),
                    kind: nk,
                    name: name.clone(),
                    qualified_name: qname.clone(),
                    signature: Some(first_line_sig(src, node)),
                    docstring: doc,
                    span,
                    arity: 0,
                    is_exported: !is_private,
                    is_test: false,
                    validated_must: false,
                    validated_may: false,
                    macro_heavy: false,
                    parent_key: Some(file_key.to_owned()),
                    decorators: Vec::new(),
                    metadata_json: None,
                });
                let mut stack = vec![node];
                while let Some(cur) = stack.pop() {
                    if cur.kind() == "field"
                        && let Some(fn_node) = cur.child_by_field_name("name")
                    {
                        let fname = node_text(src, fn_node).trim().to_owned();
                        if !fname.is_empty() {
                            let fline = start_line(cur);
                            let fkey = ids.generate(
                                rel_path,
                                "field",
                                &format!("{qname}.{fname}"),
                                fline,
                                0,
                            );
                            nodes.push(ExtractedNode {
                                local_key: fkey,
                                kind: NodeKind::Field,
                                name: fname.clone(),
                                qualified_name: format!("{qname}.{fname}"),
                                signature: Some(first_line_sig(src, cur)),
                                docstring: None,
                                span: node_span(cur),
                                arity: 0,
                                is_exported: true,
                                is_test: false,
                                validated_must: false,
                                validated_may: false,
                                macro_heavy: false,
                                parent_key: Some(skey.clone()),
                                decorators: Vec::new(),
                                metadata_json: None,
                            });
                        }
                    } else {
                        let mut c = cur.walk();
                        for ch in cur.named_children(&mut c) {
                            stack.push(ch);
                        }
                    }
                }
            }
        }
        "inductive" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(src, n).trim().to_owned())
                .unwrap_or_default();
            if !name.is_empty() {
                let qname = if ns_stack.is_empty() {
                    name.clone()
                } else {
                    format!("{}.{name}", ns_stack.join("."))
                };
                let is_private = inherited_private || lean_is_private(src, node);
                let doc = inherited_doc
                    .or_else(|| leading_doc_comment(src, node, &["/--", "/-!"]));
                let ekey = ids.generate(rel_path, "enum", &qname, line_no, 0);
                nodes.push(ExtractedNode {
                    local_key: ekey.clone(),
                    kind: NodeKind::Enum,
                    name,
                    qualified_name: qname.clone(),
                    signature: Some(first_line_sig(src, node)),
                    docstring: doc,
                    span,
                    arity: 0,
                    is_exported: !is_private,
                    is_test: false,
                    validated_must: false,
                    validated_may: false,
                    macro_heavy: false,
                    parent_key: Some(file_key.to_owned()),
                    decorators: Vec::new(),
                    metadata_json: None,
                });
                let mut stack = vec![node];
                while let Some(cur) = stack.pop() {
                    if matches!(cur.kind(), "ctor" | "ctor_alt")
                        && let Some(cn) = cur.child_by_field_name("name")
                    {
                        let cname = node_text(src, cn).trim().to_owned();
                        if !cname.is_empty() {
                            let cline = start_line(cur);
                            let ckey = ids.generate(
                                rel_path,
                                "enum_member",
                                &format!("{qname}.{cname}"),
                                cline,
                                0,
                            );
                            nodes.push(ExtractedNode {
                                local_key: ckey,
                                kind: NodeKind::EnumMember,
                                name: cname.clone(),
                                qualified_name: format!("{qname}.{cname}"),
                                signature: Some(first_line_sig(src, cur)),
                                docstring: None,
                                span: node_span(cur),
                                arity: 0,
                                is_exported: true,
                                is_test: false,
                                validated_must: false,
                                validated_may: false,
                                macro_heavy: false,
                                parent_key: Some(ekey.clone()),
                                decorators: Vec::new(),
                                metadata_json: None,
                            });
                        }
                    } else {
                        let mut c = cur.walk();
                        for ch in cur.named_children(&mut c) {
                            stack.push(ch);
                        }
                    }
                }
            }
        }
        "instance" => {
            let sig = first_line_sig(src, node);
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(src, n).trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("instance_{line_no}"));
            let qname = if ns_stack.is_empty() {
                name.clone()
            } else {
                format!("{}.{name}", ns_stack.join("."))
            };
            let is_private = inherited_private || lean_is_private(src, node);
            let doc = inherited_doc
                .or_else(|| leading_doc_comment(src, node, &["/--", "/-!"]));
            let key = ids.generate(rel_path, "function", &qname, line_no, 0);
            nodes.push(ExtractedNode {
                local_key: key.clone(),
                kind: NodeKind::Function,
                name: name.clone(),
                qualified_name: qname,
                signature: Some(sig.clone()),
                docstring: doc,
                span,
                arity: 0,
                is_exported: !is_private,
                is_test: false,
                validated_must: false,
                validated_may: false,
                macro_heavy: false,
                parent_key: Some(file_key.to_owned()),
                decorators: vec!["instance".to_owned()],
                metadata_json: None,
            });
            let class_target = node
                .child_by_field_name("type")
                .and_then(|t| lean_extract_type_head(src, t))
                .or_else(|| {
                    sig.split_once(':')
                        .map(|(_, r)| r.trim())
                        .and_then(|after| after.split_whitespace().next())
                        .map(|s| {
                            s.trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '.')
                                .to_owned()
                        })
                        .filter(|s| !s.is_empty())
                });
            if let Some(clean) = class_target {
                refs.push(ExtractedRef {
                    from_key: key.clone(),
                    target_name: clean,
                    receiver: None,
                    edge_kind: EdgeKind::Implements,
                    line: line_no,
                    col: 0,
                    flags: EdgeFlags::empty(),
                });
            }
            let mut seen = HashSet::new();
            lean_collect_refs(src, node, &key, &name, kw_set, refs, &mut seen);
        }
        "module" | "ERROR" => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                lean_walk_node(
                    src,
                    rel_path,
                    file_key,
                    ch,
                    ns_stack,
                    kw_set,
                    ids,
                    nodes,
                    refs,
                    facts,
                );
            }
        }
        _ => {}
    }
}

fn extract_lean_tree(
    rel_path: &str,
    text: &str,
    content_hash: [u8; 32],
    root: crate::tree::Node<'_>,
) -> ExtractedFile {
    let line_count = u32::try_from(text.lines().count().max(1)).unwrap_or(u32::MAX);
    let file_key = file_node_id(rel_path);
    let kw_set: HashSet<&str> = LEAN_KEYWORDS.iter().copied().collect();
    let mut ids = NodeIdAllocator::default();
    let mut nodes = vec![make_file_node(rel_path, line_count)];
    let mut refs = Vec::new();
    let mut facts = FileFacts::new(FileId::INVALID, rel_path, "lean");
    let mut ns_stack = Vec::new();

    lean_walk_node(
        text,
        rel_path,
        &file_key,
        root,
        &mut ns_stack,
        &kw_set,
        &mut ids,
        &mut nodes,
        &mut refs,
        &mut facts,
    );

    ExtractedFile {
        rel_path: rel_path.to_owned(),
        language: "lean".to_owned(),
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
    fn extracts_tla_module_extends_vars_operators_and_theorems() {
        let src = r#"
---- MODULE SampleLock ----
EXTENDS Naturals, Sequences
CONSTANT MAX_N
VARIABLES
  state,
  holder
(* nested (* comment *) InitFake == 1 *)
\* line comment FakeOp == 2
Init ==
  /\ state = "idle"
  /\ holder = 0
LOCAL Helper(x) == x + MAX_N
Next == Helper(state)
THEOREM Safety == Init => Next
====
"#;
        let out = extract_tla("formal/SampleLock.tla", src, [0; 32]);
        let names: HashSet<&str> = out.nodes.iter().map(|n| n.name.as_str()).collect();
        assert!(names.contains("SampleLock"));
        assert!(names.contains("MAX_N"));
        assert!(names.contains("state"));
        assert!(names.contains("holder"));
        assert!(names.contains("Init"));
        assert!(names.contains("Helper"));
        assert!(names.contains("Next"));
        assert!(names.contains("Safety"));
        assert!(!names.contains("InitFake"));
        assert!(!names.contains("FakeOp"));
        assert_eq!(out.file_facts.imports.len(), 2);
        let helper = out.nodes.iter().find(|n| n.name == "Helper").unwrap();
        assert!(!helper.is_exported);
        assert_eq!(helper.arity, 1);
        assert!(
            out.refs
                .iter()
                .any(|r| r.target_name == "Helper" && r.edge_kind == EdgeKind::Calls)
        );
    }

    #[test]
    fn extracts_real_panograph_spock_spec() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../formal/storage_concurrency.spock"
        );
        let src = std::fs::read_to_string(path).expect("read storage_concurrency.spock");
        let out = extract_spock("formal/storage_concurrency.spock", &src, [0; 32]);
        let names: HashSet<&str> = out.nodes.iter().map(|n| n.name.as_str()).collect();
        assert!(names.contains("State"), "missing State struct: {names:?}");
        assert!(
            names.contains("SafeRoFallback"),
            "missing SafeRoFallback invariant: {names:?}"
        );
        assert!(
            names.contains("d1_storage_concurrency"),
            "missing model d1_storage_concurrency: {names:?}"
        );
        assert!(
            out.refs
                .iter()
                .any(|r| r.receiver.as_deref() == Some("State")
                    && r.target_name == "SafeRoFallback"),
            "expected model -> State::SafeRoFallback ref"
        );
    }

    #[test]
    fn extracts_lean4_namespaces_docs_inductives_classes_and_instances() {
        let src = r#"
import Mathlib.Data.Nat.Basic
namespace Demo
/-- Adds one to a natural number. -/
def inc (n : Nat) : Nat := n + 1
/- outer /- inner def Fake := 0 -/ comment -/
theorem inc_pos (n : Nat) : inc n > 0 := by
  omega
structure Pair where
  fst : Nat
  snd : Nat
inductive Color where
  | red
  | blue
class Showable (a : Type) where
  show : a -> String
instance : Showable Color where
  show _ := "c"
end Demo
"#;
        let out = extract_lean("proofs/Demo.lean", src, [0; 32]);
        let names: HashSet<&str> = out.nodes.iter().map(|n| n.name.as_str()).collect();
        assert!(names.contains("Demo"));
        assert!(names.contains("inc"));
        assert!(names.contains("inc_pos"));
        assert!(names.contains("Pair"));
        assert!(names.contains("Color"));
        assert!(names.contains("red"));
        assert!(names.contains("blue"));
        assert!(names.contains("Showable"));
        assert!(!names.contains("Fake"));
        let inc = out.nodes.iter().find(|n| n.name == "inc").unwrap();
        assert_eq!(inc.qualified_name, "Demo.inc");
        assert!(
            inc.docstring
                .as_deref()
                .is_some_and(|d| d.contains("Adds one"))
        );
        assert!(
            out.refs
                .iter()
                .any(|r| r.target_name == "Showable" && r.edge_kind == EdgeKind::Implements)
        );
        assert!(
            out.file_facts
                .imports
                .iter()
                .any(|i| i.module_path == "Mathlib.Data.Nat.Basic")
        );
    }

    #[test]
    fn extracts_spock_use_trait_impl_for_and_spec() {
        let src = r#"
use foo/bar as baz;
const LIMIT: Int = 4;
trait Safe {
    fn ok(self) -> Bool;
}
struct Counter {
    val: Int,
}
type Event = Inc(Int) | Reset;
impl Safe for Counter {
    fn ok(self) -> Bool {
        self.val <= LIMIT
    }
}
action step(c: Counter) -> Counter {
    c
}
spec CounterSpec {
    init = Counter::ok;
}
model CounterModel {
    init = Counter::ok;
}
"#;
        let out = extract_spock("formal/counter.spock", src, [0; 32]);
        let names: HashSet<&str> = out.nodes.iter().map(|n| n.name.as_str()).collect();
        for expected in [
            "LIMIT",
            "Safe",
            "Counter",
            "val",
            "Event",
            "Inc",
            "Reset",
            "ok",
            "step",
            "CounterSpec",
            "CounterModel",
        ] {
            assert!(names.contains(expected), "missing {expected} in {names:?}");
        }
        assert!(
            out.file_facts
                .imports
                .iter()
                .any(|i| i.module_path == "foo/bar" && i.alias.as_deref() == Some("baz")),
            "missing Spock `use foo/bar as baz;` import: {:?}",
            out.file_facts.imports
        );
        assert!(
            out.refs
                .iter()
                .any(|r| r.edge_kind == EdgeKind::Implements
                    && r.receiver.as_deref() == Some("Counter")
                    && r.target_name == "Safe"),
            "missing impl Safe for Counter edge: {:?}",
            out.refs
        );
        let step_node = out.nodes.iter().find(|n| n.name == "step").unwrap();
        assert!(step_node.decorators.iter().any(|d| d == "action"));
        assert_eq!(step_node.arity, 1);
    }

    #[test]
    fn extracts_tla_pluscal_and_instance_with() {
        let src = r#"
---- MODULE PlusCalDemo ----
EXTENDS Naturals
M == INSTANCE Other WITH x <- q
(* --algorithm Algo
variables q = 0;
define
  IsEmpty == q = 0
end define;
macro Push(v) begin
  q := v;
end macro;
procedure DoWork(a) begin
  Work: return;
end procedure;
process Worker = 1
begin
  Loop: Push(1);
end process;
end algorithm; *)
====
"#;
        let out = extract_tla("formal/PlusCalDemo.tla", src, [0; 32]);
        let names: HashSet<&str> = out.nodes.iter().map(|n| n.name.as_str()).collect();
        for expected in [
            "PlusCalDemo",
            "M",
            "Algo",
            "q",
            "IsEmpty",
            "Push",
            "DoWork",
            "Worker",
        ] {
            assert!(names.contains(expected), "missing {expected} in {names:?}");
        }
        assert!(
            out.file_facts
                .imports
                .iter()
                .any(|i| i.module_path == "Other"),
            "missing INSTANCE Other import: {:?}",
            out.file_facts.imports
        );
        let push = out.nodes.iter().find(|n| n.name == "Push").unwrap();
        assert_eq!(push.arity, 1);
        assert!(push.decorators.iter().any(|d| d == "pcal_macro"));
    }

    #[test]
    fn extracts_lean4_with_hybrid_fallback_on_custom_macro_error() {
        let src = r#"
import Init.Data.Nat
structure Point where
  x : Nat
  y : Nat
def beforeMacro (n : Nat) : Nat := n + 1
-- custom syntax/notation block that triggers static parser error recovery
theorem brokenCalc : True := by
  calc True
    _ = True := rfl
def afterMacro (p : Point) : Nat := p.x + p.y
private abbrev hiddenId (n : Nat) : Nat := n
instance : Inhabited Point where
  default := ⟨0, 0⟩
"#;
        let out = extract_lean("proofs/Hybrid.lean", src, [0; 32]);
        let names: HashSet<&str> = out.nodes.iter().map(|n| n.name.as_str()).collect();
        for expected in [
            "Point",
            "x",
            "y",
            "beforeMacro",
            "brokenCalc",
            "afterMacro",
            "hiddenId",
        ] {
            assert!(names.contains(expected), "missing {expected} in {names:?}");
        }
        let hidden = out.nodes.iter().find(|n| n.name == "hiddenId").unwrap();
        assert!(!hidden.is_exported, "private abbrev must not be exported");
        assert!(
            out.refs
                .iter()
                .any(|r| r.edge_kind == EdgeKind::Implements && r.target_name == "Inhabited"),
            "missing Inhabited Implements edge: {:?}",
            out.refs
        );
    }
}
