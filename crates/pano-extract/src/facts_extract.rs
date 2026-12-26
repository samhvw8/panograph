//! Single-pass `FileFacts` extraction for non-Tree-sitter formats (`.env`, `.sql`, `.proto`,
//! `.graphql`, and non-CST template markup such as Liquid/CFML/Razor) plus shared SQL DDL/DML
//! helpers consumed by [`crate::cst_facts`].
//!
//! All Tree-sitter code languages (`JS/TS/JSX/TSX`, `Python`, `Rust`, `Go`, `Java`, `Kotlin`,
//! `C#`, `Ruby`, etc.) are extracted directly from the live CST in [`crate::cst_facts`],
//! [`crate::scope_tree`], and [`crate::wrapper_flow`] with zero extra parses and zero regex AST
//! parsing.
//!
//! # Security Invariant
//!
//! Environment variable values (secrets, tokens, connection strings, passwords)
//! are NEVER stored in `FileFacts`, `LiteralFact`, or warnings. All `.env`
//! definitions and code env-var reads pass strictly through
//! [`pano_contracts::EnvKeyOnly`].

use std::collections::HashSet;
use std::sync::LazyLock;

use pano_contracts::{
    AttrFact, FileFacts, JsxOrTemplateTagFact, LiteralFact, LiteralKind, SchemaFact,
    SchemaFactKind,
};
use pano_core::{FileId, NodeKind};
use regex::Regex;

use crate::ExtractedNode;

const EXPORTED_HTTP_METHODS: [&str; 7] = [
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS",
];

// Standalone non-Tree-sitter format regexes (SQL, Protobuf, GraphQL, Liquid, migration prefixes).
static RE_SQL_CREATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bCREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:["`\[]?[A-Za-z_][A-Za-z0-9_]*["`\]]?\.)?["`\[]?([A-Za-z_][A-Za-z0-9_]*)["`\]]?"#)
        .expect("valid SQL CREATE TABLE regex")
});
static RE_SQL_ALTER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:["`\[]?[A-Za-z_][A-Za-z0-9_]*["`\]]?\.)?["`\[]?([A-Za-z_][A-Za-z0-9_]*)["`\]]?(?:\s+([^;\n]+))?"#)
        .expect("valid SQL ALTER TABLE regex")
});
static RE_SQL_DROP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bDROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:["`\[]?[A-Za-z_][A-Za-z0-9_]*["`\]]?\.)?["`\[]?([A-Za-z_][A-Za-z0-9_]*)["`\]]?"#)
        .expect("valid SQL DROP TABLE regex")
});
static RE_SQL_TABLE_REF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:FROM|INTO|UPDATE|JOIN)\s+(?:["`\[]?[A-Za-z_][A-Za-z0-9_]*["`\]]?\.)?["`\[]?([A-Za-z_][A-Za-z0-9_]*)["`\]]?"#)
        .expect("valid SQL table ref regex")
});
static RE_SQL_WITH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bWITH\s+(?:RECURSIVE\s+)?[A-Za-z_]").expect("valid SQL WITH regex")
});
static RE_SQL_CTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\bWITH\s+(?:RECURSIVE\s+)?|\)\s*,\s*)([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^()]*\)\s*)?AS\s*(?:(?:NOT\s+)?MATERIALIZED\s*)?\(")
        .expect("valid SQL CTE regex")
});
static RE_SQL_STATEMENT: LazyLock<Regex> = LazyLock::new(|| {
    const TABLE: &str = r#"["`\[]?[A-Za-z_][A-Za-z0-9_]*["`\]]?(?:\.["`\[]?[A-Za-z_][A-Za-z0-9_]*["`\]]?)?"#;
    Regex::new(&format!(
        r"(?is)^\s*(?:(?:BEGIN|START\s+TRANSACTION)\s*;\s*)?(?:WITH\s.+?\)\s*)?(?:SELECT\s+(?P<columns>.+?)\s+FROM\s+(?:{TABLE}|\()|INSERT\s+(?:OR\s+\w+\s+|IGNORE\s+)?INTO\s+{TABLE}\s*(?:\(|VALUES|SELECT|DEFAULT|SET|AS\s)|(?-i:INSERT\s+INTO)\s+{TABLE}\s*$|UPDATE\s+(?:ONLY\s+)?{TABLE}(?:\s+(?:AS\s+)?\w+)?\s+SET\s+\S|DELETE\s+FROM\s+{TABLE}(?:\s+(?:AS\s+)?\w+)?(?:\s+(?:WHERE|USING|RETURNING|ORDER|LIMIT)\s|\s*;)|(?-i:DELETE\s+FROM)\s+{TABLE}\s*$|(?:CREATE\s+(?:TEMP(?:ORARY)?\s+)?|ALTER\s+|DROP\s+)TABLE\s+(?:IF\s+(?:NOT\s+)?EXISTS\s+)?(?:ONLY\s+)?{TABLE})"
    ))
    .expect("valid SQL statement regex")
});
static RE_SQL_SUBQUERY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?s)\(\s*SELECT\s.+?\sFROM\s+["`]?[A-Za-z_][A-Za-z0-9_.]*["`]?(?:\s+(?:AS\s+)?[A-Za-z_]\w*)?\s*(?:WHERE|JOIN|INNER|LEFT|ORDER|GROUP|LIMIT|UNION|\)|,|$)"#,
    )
    .expect("valid SQL subquery regex")
});
static RE_PROTO_SERVICE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*service\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
        .expect("valid proto service regex")
});
static RE_PROTO_RPC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*rpc\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*(?:stream\s+)?([A-Za-z0-9_.]+)\s*\)\s*returns\s*\(\s*(?:stream\s+)?([A-Za-z0-9_.]+)\s*\)")
        .expect("valid proto rpc regex")
});
static RE_GQL_TYPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:extend\s+)?type\s+(Query|Mutation|Subscription)\s*\{")
        .expect("valid graphql root type regex")
});
static RE_GQL_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*:")
        .expect("valid graphql field regex")
});
static RE_MIGRATION_SEQ: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[vV])?(\d+)[_-]").expect("valid migration seq regex")
});
static RE_LIQUID_TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\{%-?\s*(render|include|section)\s+["']([^"']+)["']"#)
        .expect("valid liquid tag regex")
});
static RE_TEMPLATE_OPEN_TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<([A-Za-z][A-Za-z0-9_.:-]*)\s+([^>]{1,400}?)/?>"#)
        .expect("valid template tag regex")
});
static RE_TEMPLATE_ATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"([A-Za-z_:@][A-Za-z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|\{([^}]*)\})"#)
        .expect("valid template attr regex")
});

/// Populate [`FileFacts`] for a `.env` file, stripping every secret value via [`EnvKeyOnly`].
#[must_use]
pub fn extract_dotenv_facts(rel_path: &str, content: &str) -> FileFacts {
    let mut facts = FileFacts::new(FileId::INVALID, rel_path, "dotenv");
    let _ = facts.ingest_dotenv_lines(content);
    facts
}

/// Populate [`FileFacts`] for a `.sql` file (DDL schemas + table references).
#[must_use]
pub fn extract_sql_facts(rel_path: &str, content: &str) -> FileFacts {
    let mut facts = FileFacts::new(FileId::INVALID, rel_path, "sql");
    let seq_order = migration_seq_from_path(rel_path);
    scan_sql_text_into(
        content,
        seq_order,
        0,
        None,
        &mut facts.schemas,
        &mut facts.literals,
    );
    facts
}

/// Populate [`FileFacts`] for a `.proto` file (gRPC services and RPC methods).
#[must_use]
pub fn extract_proto_facts(rel_path: &str, content: &str) -> FileFacts {
    let mut facts = FileFacts::new(FileId::INVALID, rel_path, "proto");
    let mut current_service: Option<String> = None;
    let mut brace_depth: i32 = 0;

    for (idx, line) in content.lines().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let stripped = strip_line_comment(line);

        if let Some(caps) = RE_PROTO_SERVICE.captures(stripped) {
            let svc = caps[1].to_owned();
            facts.schemas.push(SchemaFact {
                kind: SchemaFactKind::ProtoService,
                name: svc.clone(),
                parent: None,
                detail: None,
                seq_order: None,
                line: line_no,
            });
            current_service = Some(svc);
        } else if let Some(caps) = RE_PROTO_RPC.captures(stripped) {
            let rpc = caps[1].to_owned();
            let detail = format!("({}) -> ({})", &caps[2], &caps[3]);
            facts.schemas.push(SchemaFact {
                kind: SchemaFactKind::ProtoRpc,
                name: rpc,
                parent: current_service.clone(),
                detail: Some(detail),
                seq_order: None,
                line: line_no,
            });
        }

        for b in stripped.bytes() {
            match b {
                b'{' => brace_depth += 1,
                b'}' => {
                    brace_depth -= 1;
                    if brace_depth <= 0 {
                        brace_depth = 0;
                        current_service = None;
                    }
                }
                _ => {}
            }
        }
    }

    facts
}

/// Populate [`FileFacts`] for a `.graphql` / `.gql` schema file.
#[must_use]
pub fn extract_graphql_facts(rel_path: &str, content: &str) -> FileFacts {
    let mut facts = FileFacts::new(FileId::INVALID, rel_path, "graphql");
    let mut current_root: Option<(&'static str, SchemaFactKind)> = None;
    let mut brace_depth: i32 = 0;

    for (idx, line) in content.lines().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let trimmed = line.split('#').next().unwrap_or(line).trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(caps) = RE_GQL_TYPE.captures(trimmed) {
            current_root = match &caps[1] {
                "Query" => Some(("Query", SchemaFactKind::GraphQlQuery)),
                "Mutation" => Some(("Mutation", SchemaFactKind::GraphQlMutation)),
                "Subscription" => Some(("Subscription", SchemaFactKind::GraphQlSubscription)),
                _ => None,
            };
        } else if let Some((parent, kind)) = current_root
            && brace_depth > 0
            && let Some(caps) = RE_GQL_FIELD.captures(trimmed)
        {
            facts.schemas.push(SchemaFact {
                kind,
                name: caps[1].to_owned(),
                parent: Some(parent.to_owned()),
                detail: None,
                seq_order: None,
                line: line_no,
            });
        }

        for b in trimmed.bytes() {
            match b {
                b'{' => brace_depth += 1,
                b'}' => {
                    brace_depth -= 1;
                    if brace_depth <= 0 {
                        brace_depth = 0;
                        current_root = None;
                    }
                }
                _ => {}
            }
        }
    }

    facts
}

/// Populate non-CST metadata into [`FileFacts`] (exported HTTP method literals, walker-attached
/// decorators, walker `Imports` backfill, and non-Tree-sitter template markup tags).
#[must_use]
pub fn extract_code_facts(
    rel_path: &str,
    language: &str,
    source: &str,
    nodes: &[ExtractedNode],
    has_cst: bool,
) -> FileFacts {
    let mut facts = FileFacts::new(FileId::INVALID, rel_path, language);
    let seq_order = migration_seq_from_path(rel_path);

    // 1. Exported HTTP method functions (Next.js / SvelteKit / Remix) & walker-attached decorators.
    let mut seen_attrs: HashSet<(u32, String)> = HashSet::new();
    for node in nodes {
        if node.is_exported
            && matches!(node.kind, NodeKind::Function | NodeKind::Constant | NodeKind::Variable)
            && EXPORTED_HTTP_METHODS.contains(&node.name.as_str())
        {
            facts.literals.push(LiteralFact {
                kind: LiteralKind::ExportedHttpMethod,
                value: node.name.clone(),
                enclosing_symbol: Some(node.name.clone()),
                line: node.span.start_line,
            });
        }
        if !node.decorators.is_empty() {
            let enclosing = parent_symbol_name(node, nodes);
            for dec in &node.decorators {
                if let Some(attr) = parse_decorator_text(
                    dec,
                    Some(node.name.clone()),
                    enclosing.clone(),
                    node.span.start_line,
                ) && seen_attrs.insert((attr.line, attr.name.clone()))
                {
                    facts.attrs.push(attr);
                }
            }
        }
    }

    // 2. Non-CST document markup (Vue/Svelte/Astro `<template>` outside `<script>`, Liquid,
    //    Razor, CFML) and `cfquery` SQL bodies.
    let is_doc_markup = matches!(
        language,
        "svelte" | "vue" | "astro" | "liquid" | "razor" | "cfml"
    );
    if language == "cfquery" {
        scan_sql_text_into(
            source,
            seq_order,
            0,
            None,
            &mut facts.schemas,
            &mut facts.literals,
        );
    } else if is_doc_markup {
        for (idx, raw_line) in source.lines().enumerate() {
            let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            if language == "liquid" {
                for caps in RE_LIQUID_TAG.captures_iter(raw_line) {
                    facts.tags.push(JsxOrTemplateTagFact {
                        tag_name: caps[1].to_owned(),
                        attrs: vec![("target".to_owned(), caps[2].to_owned())],
                        enclosing_symbol: None,
                        line: line_no,
                    });
                }
            } else if raw_line.contains('<') {
                for caps in RE_TEMPLATE_OPEN_TAG.captures_iter(raw_line) {
                    let tag_name = caps[1].to_owned();
                    let mut attrs = Vec::new();
                    for ac in RE_TEMPLATE_ATTR.captures_iter(&caps[2]) {
                        let k = ac[1].to_owned();
                        let v = ac
                            .get(2)
                            .or_else(|| ac.get(3))
                            .or_else(|| ac.get(4))
                            .map_or("", |m| m.as_str())
                            .to_owned();
                        attrs.push((k, v));
                    }
                    if !attrs.is_empty() {
                        facts.tags.push(JsxOrTemplateTagFact {
                            tag_name,
                            attrs,
                            enclosing_symbol: None,
                            line: line_no,
                        });
                    }
                }
            }
        }
    }

    let _ = has_cst;
    facts
}

/// Temporary CST-backed shim used only until Pillar 2 replaces untouched-file re-hydration with
/// persisted `file_surfaces` (deleted in Pillar 2).
pub fn populate_js_module_surface(source: &str, facts: &mut FileFacts) {
    let mut parser = tree_sitter::Parser::new();
    let lang = if facts.language == "tsx" {
        pano_grammars::LanguageId::Tsx
    } else if facts.language == "jsx" {
        pano_grammars::LanguageId::Jsx
    } else if facts.language == "javascript" {
        pano_grammars::LanguageId::JavaScript
    } else {
        pano_grammars::LanguageId::TypeScript
    };
    if parser.set_language(&pano_grammars::language_for(lang)).is_err() {
        return;
    }
    let Some(tree) = parser.parse(source, None) else {
        return;
    };
    let pos = crate::scope_tree::CstPos {
        source,
        map: None,
        line_offset: 0,
    };
    let scopes = crate::scope_tree::ScopeTree::build(tree.root_node(), pos, &facts.language);
    let mut cst = crate::cst_facts::CstCollected::default();
    crate::cst_facts::collect(
        tree.root_node(),
        pos,
        &scopes,
        &facts.rel_path,
        &facts.language,
        &mut cst,
    );
    cst.apply_to(facts);
}

/// Temporary CST-backed shim used only until Pillar 2 replaces untouched-file re-hydration with
/// persisted `file_surfaces` (deleted in Pillar 2).
pub fn populate_py_module_surface(source: &str, facts: &mut FileFacts) {
    let mut parser = tree_sitter::Parser::new();
    if parser
        .set_language(&pano_grammars::language_for(pano_grammars::LanguageId::Python))
        .is_err()
    {
        return;
    }
    let Some(tree) = parser.parse(source, None) else {
        return;
    };
    let pos = crate::scope_tree::CstPos {
        source,
        map: None,
        line_offset: 0,
    };
    let scopes = crate::scope_tree::ScopeTree::build(tree.root_node(), pos, "python");
    let mut cst = crate::cst_facts::CstCollected::default();
    crate::cst_facts::collect(
        tree.root_node(),
        pos,
        &scopes,
        &facts.rel_path,
        "python",
        &mut cst,
    );
    cst.apply_to(facts);
}

pub(crate) fn is_sql_statement_or_subquery(text: &str) -> bool {
    is_sql_statement(text) || RE_SQL_SUBQUERY.is_match(text)
}

pub(crate) fn is_sql_statement(text: &str) -> bool {
    let Some(head) = RE_SQL_STATEMENT.captures(text) else {
        return false;
    };
    head.name("columns").is_none_or(|columns| {
        let list = columns.as_str().trim();
        let list = list
            .get(..9)
            .filter(|w| w.eq_ignore_ascii_case("distinct "))
            .map_or(list, |_| &list[9..]);
        list.split(',').all(|column| {
            let words: Vec<&str> = column.split_whitespace().collect();
            words.len() == 1
                || column.contains(['(', ')', '\'', '*', '+', '|'])
                || words.iter().any(|w| w.eq_ignore_ascii_case("as"))
        })
    })
}

pub(crate) fn looks_like_route_path(s: &str) -> bool {
    if !s.starts_with('/') || s.len() < 2 || s.len() > 160 {
        return false;
    }
    if s.starts_with("//") || s.starts_with("/*") || s.contains(' ') || s.contains('\t') {
        return false;
    }
    if s.ends_with(".js")
        || s.ends_with(".ts")
        || s.ends_with(".css")
        || s.ends_with(".png")
        || s.ends_with(".svg")
    {
        return false;
    }
    s.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'/' | b'-' | b'_' | b'.' | b':' | b'{' | b'}' | b'*' | b'[' | b']')
    })
}

pub(crate) fn scan_sql_text_into(
    sql: &str,
    seq_order: Option<u32>,
    line_offset: u32,
    enclosing: Option<&str>,
    schemas: &mut Vec<SchemaFact>,
    literals: &mut Vec<LiteralFact>,
) {
    let mut seen_tables: HashSet<(u32, String)> = HashSet::new();
    let ctes = cte_names(sql);
    for (idx, line) in sql.lines().enumerate() {
        let line_no = line_offset.saturating_add(u32::try_from(idx + 1).unwrap_or(u32::MAX));
        let clean = line.split("--").next().unwrap_or(line);

        for caps in RE_SQL_CREATE.captures_iter(clean) {
            let table = caps[1].to_owned();
            schemas.push(SchemaFact {
                kind: SchemaFactKind::SqlCreateTable,
                name: table.clone(),
                parent: None,
                detail: None,
                seq_order,
                line: line_no,
            });
            seen_tables.insert((line_no, table));
        }

        for caps in RE_SQL_ALTER.captures_iter(clean) {
            let table = caps[1].to_owned();
            let detail = caps.get(2).map(|m| m.as_str().trim().to_owned());
            schemas.push(SchemaFact {
                kind: SchemaFactKind::SqlAlterTable,
                name: table.clone(),
                parent: None,
                detail,
                seq_order,
                line: line_no,
            });
            seen_tables.insert((line_no, table));
        }

        for caps in RE_SQL_DROP.captures_iter(clean) {
            let table = caps[1].to_owned();
            schemas.push(SchemaFact {
                kind: SchemaFactKind::SqlDropTable,
                name: table.clone(),
                parent: None,
                detail: None,
                seq_order,
                line: line_no,
            });
            seen_tables.insert((line_no, table));
        }

        for caps in RE_SQL_TABLE_REF.captures_iter(clean) {
            let table = caps[1].to_owned();
            let at = caps.get(0).expect("group 0 is the match");
            if is_sql_keyword(&table)
                || !reads_a_table(&clean[..at.start()], at.as_str(), &clean[at.end()..])
                || ctes.iter().any(|(name, lines)| {
                    lines.contains(&idx) && name.eq_ignore_ascii_case(&table)
                })
            {
                continue;
            }
            if seen_tables.insert((line_no, table.clone())) {
                literals.push(LiteralFact {
                    kind: LiteralKind::TableName,
                    value: table,
                    enclosing_symbol: enclosing.map(str::to_owned),
                    line: line_no,
                });
            }
        }
    }
}

fn reads_a_table(before: &str, matched: &str, after: &str) -> bool {
    let verb = matched
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    let previous = before
        .split_whitespace()
        .next_back()
        .unwrap_or("")
        .to_ascii_uppercase();
    match verb.as_str() {
        "UPDATE" => !matches!(previous.as_str(), "KEY" | "FOR"),
        "FROM" | "JOIN" if after.trim_start().starts_with('(') => false,
        "FROM" => {
            let mut depth = 0i32;
            let call = before.char_indices().rev().find_map(|(i, c)| {
                depth += match c {
                    ')' => 1,
                    '(' => -1,
                    _ => 0,
                };
                (depth < 0).then(|| before[..i].trim_end().to_ascii_uppercase())
            });
            previous != "DISTINCT"
                && !call.is_some_and(|c| {
                    ["EXTRACT", "SUBSTRING", "TRIM", "OVERLAY"]
                        .iter()
                        .any(|f| c.ends_with(f))
                })
        }
        _ => true,
    }
}

fn cte_names(sql: &str) -> Vec<(String, std::ops::Range<usize>)> {
    let mut out = Vec::new();
    let mut first_line = 0usize;
    for statement in sql.split_inclusive(';') {
        let next_line = first_line + statement.matches('\n').count();
        if let Some(with) = RE_SQL_WITH.find(statement) {
            let recursive = with.as_str().to_ascii_uppercase().contains("RECURSIVE");
            for caps in RE_SQL_CTE.captures_iter(&statement[with.start()..]) {
                let body_start = with.start() + caps.get(0).expect("group 0").end();
                let mut depth = 1i32;
                let body_len = statement[body_start..]
                    .find(|c| {
                        depth += match c {
                            '(' => 1,
                            ')' => -1,
                            _ => 0,
                        };
                        depth == 0
                    })
                    .unwrap_or(statement.len() - body_start);
                let body = &statement[body_start..body_start + body_len];
                let reads_itself = RE_SQL_TABLE_REF
                    .captures_iter(body)
                    .any(|r| r[1].eq_ignore_ascii_case(&caps[1]));
                if recursive || !reads_itself {
                    out.push((caps[1].to_owned(), first_line..next_line + 1));
                }
            }
        }
        first_line = next_line;
    }
    out
}

fn is_sql_keyword(ident: &str) -> bool {
    matches!(
        ident.to_ascii_uppercase().as_str(),
        "SELECT" | "WHERE" | "SET" | "VALUES" | "AS" | "ON" | "AND" | "OR" | "NOT" | "NULL" | "TABLE"
    )
}

pub(crate) fn migration_seq_from_path(rel_path: &str) -> Option<u32> {
    let fname = rel_path.rsplit('/').next().unwrap_or(rel_path);
    RE_MIGRATION_SEQ
        .captures(fname)
        .and_then(|c| c[1].parse::<u32>().ok())
}

fn strip_line_comment(line: &str) -> &str {
    line.split("//").next().unwrap_or(line)
}

pub(crate) fn is_control_flow_keyword(ident: &str) -> bool {
    matches!(
        ident,
        "if" | "for"
            | "while"
            | "switch"
            | "catch"
            | "match"
            | "return"
            | "sizeof"
            | "typeof"
            | "fn"
            | "func"
            | "def"
            | "class"
            | "struct"
            | "enum"
            | "elif"
            | "else"
            | "except"
            | "with"
            | "yield"
            | "await"
            | "new"
            | "delete"
            | "throw"
    )
}

pub(crate) fn strip_quotes(s: &str) -> &str {
    let bytes = s.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'')
            || (bytes[0] == b'`' && bytes[bytes.len() - 1] == b'`'))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn parse_attr_args(raw: &str) -> (Vec<String>, Vec<(String, String)>) {
    let mut positional = Vec::new();
    let mut named = Vec::new();
    for part in raw.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((k, v)) = p.split_once('=') {
            named.push((k.trim().to_owned(), strip_quotes(v.trim()).to_owned()));
        } else {
            positional.push(strip_quotes(p).to_owned());
        }
    }
    (positional, named)
}

fn parse_decorator_text(
    raw: &str,
    target_symbol: Option<String>,
    enclosing_symbol: Option<String>,
    line: u32,
) -> Option<AttrFact> {
    let trimmed = raw
        .trim()
        .trim_start_matches('@')
        .trim_start_matches("#[")
        .trim_start_matches("#![")
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim();
    if trimmed.is_empty() {
        return None;
    }
    let (name, args, named_args) = if let Some(open) = trimmed.find('(') {
        let name = trimmed[..open].trim().to_owned();
        let inner = trimmed[open + 1..].trim_end_matches(')').trim();
        let (args, named) = parse_attr_args(inner);
        (name, args, named)
    } else {
        (trimmed.to_owned(), Vec::new(), Vec::new())
    };
    if name.is_empty() {
        return None;
    }
    Some(AttrFact {
        name,
        args,
        named_args,
        target_symbol,
        enclosing_symbol,
        line,
    })
}

fn parent_symbol_name(node: &ExtractedNode, nodes: &[ExtractedNode]) -> Option<String> {
    let pkey = node.parent_key.as_deref()?;
    nodes
        .iter()
        .find(|n| n.local_key == pkey && n.kind != NodeKind::File)
        .map(|n| n.name.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tables(sql: &str) -> Vec<String> {
        let mut facts = FileFacts::new(FileId::INVALID, "a.sql", "sql");
        scan_sql_text_into(sql, None, 0, None, &mut facts.schemas, &mut facts.literals);
        let mut names: Vec<String> = facts
            .literals
            .into_iter()
            .filter(|l| l.kind == LiteralKind::TableName)
            .map(|l| l.value)
            .collect();
        names.dedup();
        names
    }

    #[test]
    fn sql_syntax_that_reuses_a_table_keyword_names_no_table() {
        for (sql, want) in [
            (
                "INSERT INTO hits (k) VALUES (1) ON DUPLICATE KEY UPDATE n = n + 1",
                vec!["hits"],
            ),
            (
                "INSERT INTO hits (k) VALUES (1) ON CONFLICT (k) DO UPDATE SET n = 1 RETURNING k",
                vec!["hits"],
            ),
            ("SELECT id FROM jobs FOR UPDATE SKIP LOCKED", vec!["jobs"]),
            (
                "SELECT EXTRACT(EPOCH FROM created_at) FROM events",
                vec!["events"],
            ),
            (
                "SELECT id FROM events WHERE a IS DISTINCT FROM b",
                vec!["events"],
            ),
            (
                "SELECT * FROM generate_series(1, 3) JOIN days ON true",
                vec!["days"],
            ),
            (
                "DELETE FROM jobs WHERE id IN (SELECT id FROM gone)",
                vec!["jobs", "gone"],
            ),
        ] {
            assert_eq!(tables(sql), want, "{sql}");
        }
    }

    #[test]
    fn a_cte_name_is_no_table_in_its_own_statement() {
        assert_eq!(
            tables("WITH gone AS (DELETE FROM orders RETURNING *) INSERT INTO archive SELECT * FROM gone"),
            ["orders", "archive"]
        );
        assert_eq!(
            tables("WITH RECURSIVE tree AS (\n SELECT id FROM nodes UNION SELECT id FROM tree\n), leaf (id) AS (SELECT id FROM tree)\nSELECT * FROM leaf JOIN owners ON true"),
            ["nodes", "owners"]
        );
        assert_eq!(
            tables("WITH days AS (SELECT * FROM days WHERE ok) SELECT 1"),
            ["days"]
        );
        assert_eq!(
            tables("WITH gone AS (SELECT 1) SELECT * FROM gone;\nSELECT * FROM gone"),
            ["gone"]
        );
    }

    #[test]
    fn cst_multiline_strings_hold_sql_only_when_not_in_comments_or_prose() {
        let py_src = "def f(c):\n    \"\"\"Select the best\n    row from memory.\"\"\"\n    # SELECT * FROM fake_comment_table\n    c.execute(\"\"\"\n        INSERT INTO orders (id)\n        VALUES (1)\n    \"\"\")\n";
        let py_ext = crate::extract_file("q.py", py_src.as_bytes()).unwrap();
        let py_tables: Vec<&str> = py_ext
            .file_facts
            .literals
            .iter()
            .filter(|l| l.kind == LiteralKind::TableName)
            .map(|l| l.value.as_str())
            .collect();
        assert_eq!(py_tables, vec!["orders"]);

        let ts_src = "// SELECT * FROM comment_only\nconst q = `\n  UPDATE jobs\n  SET done = true\n`;\n";
        let ts_ext = crate::extract_file("q.ts", ts_src.as_bytes()).unwrap();
        let ts_tables: Vec<&str> = ts_ext
            .file_facts
            .literals
            .iter()
            .filter(|l| l.kind == LiteralKind::TableName)
            .map(|l| l.value.as_str())
            .collect();
        assert_eq!(ts_tables, vec!["jobs"]);
    }
}
