//! Native Tree-sitter 0.25 host->guest sub-range injection engine (`Parser::set_included_ranges`).
//!
//! Runs bounded (`depth <= MAX_INJECTION_DEPTH`) sub-range guest parsing for `emit = "inject"`
//! `.scm` overlay rules and standalone `.graphql` files, preserving exact original host file
//! byte, line, and column offsets with zero false positives in comments.

use std::collections::HashSet;
use std::sync::Arc;

use pano_contracts::{
    ContractRole, FileFacts, LiteralFact, LiteralKind, SchemaFact, SchemaFactKind, TopicEvent,
    graphql_contract_key, table_contract_key,
};
use pano_core::{ContractKind, FileId};
use tree_sitter::{Node, Parser, Point, Range};

use crate::facts_extract::{migration_seq_from_path, scan_sql_text_into};
use crate::langs::grammar_for;
use crate::tree::{Utf16Map, parse_included_ranges_no_observe};
use crate::ts_query::{Collected, TsQuerySet, observe_guest_tree};

/// Hard recursion bound on host->guest->guest sub-range parsing.
pub(crate) const MAX_INJECTION_DEPTH: u8 = 2;

/// One pending guest injection extracted from a host CST match.
#[derive(Debug, Clone)]
pub(crate) struct InjectionJob {
    pub(crate) pack_id: String,
    pub(crate) rule_id: String,
    pub(crate) guest_lang: String,
    pub(crate) ranges: Vec<Range>,
    pub(crate) enclosing_symbol: Option<String>,
}

/// Convert a host CST content node (`string`, `template_string`, `raw_string_literal`, HTML
/// `raw_text`, etc.) into exact UTF-8 [`tree_sitter::Range`]s inside `host_source`.
///
/// For JS/TS template strings containing `${...}` interpolations, emits one `Range` per
/// `string_fragment` child so guest parsers skip host expressions while keeping exact line/col
/// coordinates across multi-line templates.
#[must_use]
pub(crate) fn extract_content_ranges(
    node: Node<'_>,
    host_source: &str,
    map: Option<&Utf16Map>,
) -> Vec<Range> {
    if node.is_error() || node.is_missing() || node.has_error() {
        return Vec::new();
    }
    let to_utf8_span = |n: Node<'_>| -> (usize, usize) {
        match map {
            Some(m) => (m.to8(n.start_byte()), m.to8(n.end_byte())),
            None => (n.start_byte(), n.end_byte()),
        }
    };

    // 1. Prefer explicit fragment children (`string_fragment` / `string_content` / `raw_text`)
    //    when present so `${...}` template interpolations are cleanly excluded.
    let mut fragments: Vec<(usize, usize)> = Vec::new();
    if matches!(
        node.kind(),
        "template_string" | "string" | "interpreted_string_literal" | "raw_text"
    ) {
        let mut cursor = node.walk();
        for ch in node.children(&mut cursor) {
            if ch.is_error() || ch.is_missing() {
                continue;
            }
            if matches!(
                ch.kind(),
                "string_fragment" | "string_content" | "raw_text" | "interpreted_string_literal_content"
            ) {
                let (s, e) = to_utf8_span(ch);
                if s < e && host_source.get(s..e).is_some() {
                    fragments.push((s, e));
                }
            }
        }
    }

    if !fragments.is_empty() {
        return fragments
            .into_iter()
            .filter_map(|(s, e)| range_from_utf8_span(host_source, s, e))
            .collect();
    }

    // 2. Plain string or raw text node: trim matching outer quotes/delimiters in UTF-8 bytes.
    let (raw_s, raw_e) = to_utf8_span(node);
    if raw_s >= raw_e {
        return Vec::new();
    }
    let Some(slice) = host_source.get(raw_s..raw_e) else {
        return Vec::new();
    };
    let (trim_s, trim_e) = trim_string_delimiters(slice);
    let abs_s = raw_s + trim_s;
    let abs_e = raw_s + trim_e;
    if abs_s >= abs_e || host_source.get(abs_s..abs_e).is_none() {
        return Vec::new();
    }
    range_from_utf8_span(host_source, abs_s, abs_e).into_iter().collect()
}

/// Execute one [`InjectionJob`] against `host_source` using native `Parser::set_included_ranges`
/// (or exact range-sliced SQL scanning) at bounded recursion depth `depth`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_injection_job(
    job: &InjectionJob,
    host_source: &str,
    line_offset: u32,
    rel_path: &str,
    set: &Arc<TsQuerySet>,
    depth: u8,
    out: &mut Collected,
) {
    if depth >= MAX_INJECTION_DEPTH || job.ranges.is_empty() || crate::stack::exhausted() {
        return;
    }

    let mut valid_ranges: Vec<Range> = Vec::with_capacity(job.ranges.len());
    let mut had_invalid_range = false;
    for &r in &job.ranges {
        if r.start_byte < r.end_byte && host_source.get(r.start_byte..r.end_byte).is_some() {
            valid_ranges.push(r);
        } else {
            had_invalid_range = true;
        }
    }
    if had_invalid_range {
        out.warn_malformed_once(
            rel_path,
            &job.pack_id,
            &job.rule_id,
            "skipped out-of-bounds or non-UTF-8 injection sub-range",
        );
    }
    if valid_ranges.is_empty() {
        return;
    }

    let guest = job.guest_lang.trim().to_ascii_lowercase();
    match guest.as_str() {
        "sql" | "postgres" | "postgresql" | "mysql" | "sqlite" => {
            let seq_order = migration_seq_from_path(rel_path);
            let before_schemas = out.cst.schemas.len();
            let before_lits = out.cst.literals.len();
            for r in &valid_ranges {
                let Some(slice) = host_source.get(r.start_byte..r.end_byte) else {
                    continue;
                };
                let cleaned = strip_sql_block_comments_preserving_newlines(slice);
                let base_line = line_offset.saturating_add(u32::try_from(r.start_point.row).unwrap_or(0));
                scan_sql_text_into(
                    &cleaned,
                    seq_order,
                    base_line,
                    job.enclosing_symbol.as_deref(),
                    &mut out.cst.schemas,
                    &mut out.cst.literals,
                );
            }
            // For custom repo-local packs, mirror extracted SQL tables into `topic_events` tagged
            // with `job.pack_id` so the custom pack's contract attribution is directly visible.
            if job.pack_id != "injections" {
                let mut seen: HashSet<(String, ContractRole, u32)> = HashSet::new();
                for s in &out.cst.schemas[before_schemas..] {
                    let role = match s.kind {
                        SchemaFactKind::SqlCreateTable => ContractRole::Schema,
                        SchemaFactKind::SqlAlterTable | SchemaFactKind::SqlDropTable => {
                            ContractRole::Migration
                        }
                        _ => continue,
                    };
                    let key = table_contract_key(&s.name);
                    if seen.insert((key.clone(), role, s.line)) {
                        out.topic_events.push(TopicEvent {
                            pack_id: job.pack_id.clone(),
                            rule_id: job.rule_id.clone(),
                            contract_kind: ContractKind::Table,
                            key,
                            role,
                            symbol: job.enclosing_symbol.clone(),
                            line: s.line,
                        });
                    }
                }
                for l in &out.cst.literals[before_lits..] {
                    if l.kind == LiteralKind::TableName {
                        let key = table_contract_key(&l.value);
                        if seen.insert((key.clone(), ContractRole::Consumer, l.line)) {
                            out.topic_events.push(TopicEvent {
                                pack_id: job.pack_id.clone(),
                                rule_id: job.rule_id.clone(),
                                contract_kind: ContractKind::Table,
                                key,
                                role: ContractRole::Consumer,
                                symbol: l.enclosing_symbol.clone().or_else(|| job.enclosing_symbol.clone()),
                                line: l.line,
                            });
                        }
                    }
                }
            }
        }
        "graphql" | "gql" => {
            let Some(grammar) = grammar_for("graphql") else {
                return;
            };
            let mut parser = Parser::new();
            if parser.set_language(&grammar).is_err() {
                return;
            }
            let Ok(tree) =
                parse_included_ranges_no_observe(&mut parser, host_source, &valid_ranges, "graphql")
            else {
                return;
            };
            let (raw, _) = tree.raw();
            collect_graphql_cst(
                raw.root_node(),
                host_source,
                line_offset,
                &job.pack_id,
                &job.rule_id,
                job.enclosing_symbol.as_deref(),
                &mut out.cst.schemas,
                &mut out.cst.literals,
                &mut out.topic_events,
            );
        }
        other => {
            let norm = match other {
                "js" | "javascript" => "javascript",
                "ts" | "typescript" => "typescript",
                "tsx" => "tsx",
                "jsx" => "jsx",
                "html" | "htm" => "html",
                "yaml" | "yml" => "yaml",
                "py" | "python" => "python",
                "rs" | "rust" => "rust",
                "rb" | "ruby" => "ruby",
                "cs" | "c#" | "c_sharp" | "csharp" => "csharp",
                "sh" | "zsh" | "bash" => "bash",
                "tf" | "hcl" | "terraform" => "terraform",
                "kt" | "kotlin" => "kotlin",
                "cc" | "cxx" | "cpp" => "cpp",
                raw => raw,
            };
            let Some(grammar) = grammar_for(norm) else {
                return;
            };
            let mut parser = Parser::new();
            if parser.set_language(&grammar).is_err() {
                return;
            }
            if let Ok(tree) =
                parse_included_ranges_no_observe(&mut parser, host_source, &valid_ranges, norm)
            {
                observe_guest_tree(
                    &tree,
                    host_source,
                    line_offset,
                    rel_path,
                    norm,
                    set,
                    depth + 1,
                    out,
                );
            }
        }
    }
}

/// Extract standalone `.graphql` / `.gql` schema and operation facts directly from the
/// `tree-sitter-graphql` CST (retiring regex line-scanning and brace counters).
#[must_use]
pub(crate) fn extract_graphql_cst_facts(rel_path: &str, content: &str) -> FileFacts {
    let mut facts = FileFacts::new(FileId::INVALID, rel_path, "graphql");
    let Some(grammar) = grammar_for("graphql") else {
        return facts;
    };
    let mut parser = Parser::new();
    if parser.set_language(&grammar).is_err() {
        return facts;
    }
    let Some(tree) = parser.parse(content, None) else {
        return facts;
    };
    let mut events = Vec::new();
    collect_graphql_cst(
        tree.root_node(),
        content,
        0,
        "grpc-async",
        "graphql-cst",
        None,
        &mut facts.schemas,
        &mut facts.literals,
        &mut events,
    );
    facts
}

#[allow(clippy::too_many_arguments)]
fn collect_graphql_cst(
    root: Node<'_>,
    source: &str,
    line_offset: u32,
    pack_id: &str,
    rule_id: &str,
    enclosing_symbol: Option<&str>,
    schemas: &mut Vec<SchemaFact>,
    literals: &mut Vec<LiteralFact>,
    topic_events: &mut Vec<TopicEvent>,
) {
    let text_of = |n: Node<'_>| source.get(n.byte_range()).unwrap_or("").trim();
    let line_of = |n: Node<'_>| {
        line_offset
            .saturating_add(u32::try_from(n.start_position().row).unwrap_or(0))
            .saturating_add(1)
    };

    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.is_error() || node.is_missing() {
            continue;
        }
        match node.kind() {
            "object_type_definition" | "object_type_extension" => {
                let mut type_name = None;
                let mut fields_def = None;
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    match ch.kind() {
                        "name" if type_name.is_none() => type_name = Some(text_of(ch)),
                        "fields_definition" => fields_def = Some(ch),
                        _ => {}
                    }
                }
                let root_kind = match type_name {
                    Some("Query") => Some(("Query", SchemaFactKind::GraphQlQuery, "query")),
                    Some("Mutation") => Some(("Mutation", SchemaFactKind::GraphQlMutation, "mutation")),
                    Some("Subscription") => {
                        Some(("Subscription", SchemaFactKind::GraphQlSubscription, "subscription"))
                    }
                    _ => None,
                };
                if let (Some((parent, kind, _op_prefix)), Some(fdef)) = (root_kind, fields_def) {
                    let mut fc = fdef.walk();
                    for fd in fdef.named_children(&mut fc) {
                        if fd.kind() == "field_definition" {
                            let mut fdc = fd.walk();
                            if let Some(name_node) = fd
                                .named_children(&mut fdc)
                                .find(|n| n.kind() == "name")
                            {
                                let field_name = text_of(name_node).to_owned();
                                if !field_name.is_empty() {
                                    let line = line_of(name_node);
                                    schemas.push(SchemaFact {
                                        kind,
                                        name: field_name.clone(),
                                        parent: Some(parent.to_owned()),
                                        detail: None,
                                        seq_order: None,
                                        line,
                                    });
                                    if pack_id != "grpc-async" && pack_id != "injections" {
                                        topic_events.push(TopicEvent {
                                            pack_id: pack_id.to_owned(),
                                            rule_id: rule_id.to_owned(),
                                            contract_kind: ContractKind::GraphQl,
                                            key: graphql_contract_key(parent, &field_name),
                                            role: ContractRole::Schema,
                                            symbol: enclosing_symbol.map(str::to_owned),
                                            line,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                continue;
            }
            "operation_definition" => {
                let mut op_type = "query";
                let mut sel_set = None;
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    match ch.kind() {
                        "operation_type" => {
                            let t = text_of(ch);
                            if matches!(t, "query" | "mutation" | "subscription") {
                                op_type = t;
                            }
                        }
                        "selection_set" => sel_set = Some(ch),
                        _ => {}
                    }
                }
                if let Some(ss) = sel_set {
                    let mut sc = ss.walk();
                    for sel in ss.named_children(&mut sc) {
                        if sel.kind() != "selection" {
                            continue;
                        }
                        let mut sel_c = sel.walk();
                        for inner in sel.named_children(&mut sel_c) {
                            if inner.kind() != "field" {
                                continue;
                            }
                            let mut fic = inner.walk();
                            if let Some(name_node) =
                                inner.named_children(&mut fic).find(|n| n.kind() == "name")
                            {
                                let field_name = text_of(name_node).to_owned();
                                if !field_name.is_empty() && !field_name.starts_with("__") {
                                    let line = line_of(name_node);
                                    let op_title = match op_type {
                                        "mutation" => "Mutation",
                                        "subscription" => "Subscription",
                                        _ => "Query",
                                    };
                                    literals.push(LiteralFact {
                                        kind: LiteralKind::GraphQlField,
                                        value: format!("{op_title}.{field_name}"),
                                        enclosing_symbol: enclosing_symbol.map(str::to_owned),
                                        line,
                                    });
                                    if pack_id != "grpc-async" && pack_id != "injections" {
                                        topic_events.push(TopicEvent {
                                            pack_id: pack_id.to_owned(),
                                            rule_id: rule_id.to_owned(),
                                            contract_kind: ContractKind::GraphQl,
                                            key: graphql_contract_key(op_title, &field_name),
                                            role: ContractRole::Consumer,
                                            symbol: enclosing_symbol.map(str::to_owned),
                                            line,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                continue;
            }
            _ => {}
        }
        let mut c = node.walk();
        let children: Vec<Node<'_>> = node.named_children(&mut c).collect();
        for ch in children.into_iter().rev() {
            stack.push(ch);
        }
    }
}

fn range_from_utf8_span(source: &str, start_byte: usize, end_byte: usize) -> Option<Range> {
    if start_byte >= end_byte || end_byte > source.len() {
        return None;
    }
    if !source.is_char_boundary(start_byte) || !source.is_char_boundary(end_byte) {
        return None;
    }
    let start_point = point_at_byte(source, start_byte);
    let end_point = point_at_byte(source, end_byte);
    Some(Range {
        start_byte,
        end_byte,
        start_point,
        end_point,
    })
}

fn point_at_byte(source: &str, byte_offset: usize) -> Point {
    let prefix = &source[..byte_offset];
    let row = prefix.bytes().filter(|&b| b == b'\n').count();
    let column = match prefix.rfind('\n') {
        Some(nl) => byte_offset - nl - 1,
        None => byte_offset,
    };
    Point { row, column }
}

fn trim_string_delimiters(raw: &str) -> (usize, usize) {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    if len == 0 {
        return (0, 0);
    }

    // Rust raw strings: `r#"..."#`, `r"..."`, `br#"..."#`
    let mut start = 0usize;
    if bytes.starts_with(b"br") || bytes.starts_with(b"rb") {
        start = 2;
    } else if bytes.starts_with(b"r") && bytes.get(1).is_some_and(|&b| b == b'#' || b == b'"') {
        start = 1;
    }
    if start > 0 && start < len {
        let mut hashes = 0usize;
        while start + hashes < len && bytes[start + hashes] == b'#' {
            hashes += 1;
        }
        if bytes.get(start + hashes) == Some(&b'"') {
            let open_end = start + hashes + 1;
            let close_len = hashes + 1;
            if len >= open_end + close_len
                && bytes[len - close_len] == b'"'
                && bytes[len - hashes..].iter().all(|&b| b == b'#')
            {
                return (open_end, len - close_len);
            }
        }
    }

    // Python string prefixes (`r`, `f`, `b`, `u`, `rf`, `fr`, `rb`, `br`)
    let mut py_start = 0usize;
    while py_start < 2
        && py_start < len
        && matches!(bytes[py_start], b'r' | b'R' | b'f' | b'F' | b'b' | b'B' | b'u' | b'U')
    {
        py_start += 1;
    }
    let rest = &raw[py_start..];
    for delim in ["\"\"\"", "'''", "\"", "'", "`"] {
        if rest.len() >= delim.len() * 2 && rest.starts_with(delim) && rest.ends_with(delim) {
            return (py_start + delim.len(), len - delim.len());
        }
    }
    (0, len)
}

/// Strip `/* ... */` SQL block comments while keeping every `\n` so line numbers stay exact.
fn strip_sql_block_comments_preserving_newlines(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut in_block = false;
    while i < bytes.len() {
        if in_block {
            if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                in_block = false;
                out.push_str("  ");
                i += 2;
            } else if bytes[i] == b'\n' {
                out.push('\n');
                i += 1;
            } else {
                i += 1;
            }
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            in_block = true;
            out.push_str("  ");
            i += 2;
        } else {
            let ch = input[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}
