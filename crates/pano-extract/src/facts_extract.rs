//! Single-pass `FileFacts` and high-signal literal extraction.
//!
//! Populates [`pano_contracts::FileFacts`] directly from the in-memory file
//! bytes and extracted AST symbols during [`crate::extract_file`] with zero
//! second disk reads.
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
    AttrFact, CallFact, EnvAccessRole, EnvKeyOnly, FileFacts, ImportFact, JsxOrTemplateTagFact,
    LiteralFact, LiteralKind, SchemaFact, SchemaFactKind,
};
use pano_core::{EdgeKind, FileId, NodeKind};
use regex::Regex;

use crate::{ExtractedNode, ExtractedRef};

const EXPORTED_HTTP_METHODS: [&str; 7] = [
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS",
];

// Compiled regexes (pure Rust `regex` crate — zero `regress`).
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

// Code import patterns
static RE_JS_IMPORT_FROM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*import\s+(?:type\s+)?(.+?)\s+from\s+["']([^"']+)["']"#)
        .expect("valid JS import regex")
});
static RE_JS_REQUIRE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*|\{[^}]+\})\s*=\s*require\(\s*["']([^"']+)["']\s*\)"#)
        .expect("valid JS require regex")
});
static RE_PY_FROM_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*from\s+([A-Za-z0-9_.]+)\s+import\s+(.+)")
        .expect("valid Python from-import regex")
});
static RE_PY_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*import\s+([A-Za-z0-9_.]+)(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?")
        .expect("valid Python import regex")
});
static RE_GO_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*(?:import\s+)?(?:([A-Za-z_][A-Za-z0-9_]*|\.)\s+)?"([^"]+)""#)
        .expect("valid Go import regex")
});
static RE_RUST_USE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+([^;]+);")
        .expect("valid Rust use regex")
});

// Attribute / decorator patterns
static RE_AT_DECORATOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*@([A-Za-z_][A-Za-z0-9_.]*)(?:\((.*)\))?\s*$")
        .expect("valid @decorator regex")
});
static RE_RUST_ATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*#!?\[([A-Za-z_][A-Za-z0-9_:]*)(?:\((.*)\))?\]\s*$")
        .expect("valid Rust attr regex")
});
static RE_CSHARP_ATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*\[([A-Za-z_][A-Za-z0-9_.]*)(?:\((.*)\))?\]\s*$")
        .expect("valid C# attr regex")
});

// Call patterns (receiver.callee(...) or bare callee(...))
static RE_ASSIGN_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:const|let|var|val)\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*(?:await\s+)?")
        .expect("valid assign prefix regex")
});
static RE_GO_SHORT_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:=\s*")
        .expect("valid Go assign prefix regex")
});
static RE_CALL_SITE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:([A-Za-z_$][A-Za-z0-9_$.]*)(?:\.|::))?([A-Za-z_$][A-Za-z0-9_$]*)\(")
        .expect("valid call site regex")
});
static RE_RUBY_ROUTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*(get|post|put|patch|delete|resources|resource|namespace|scope)\s+(:[A-Za-z_][A-Za-z0-9_]*|["'][^"']+["'])"#)
        .expect("valid Ruby route regex")
});

// Env variable read patterns in application code (key-only!)
static RE_ENV_DOT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u:\b)(?:process\.env|import\.meta\.env|Bun\.env)\.([A-Za-z_][A-Za-z0-9_]*)(?-u:\b)")
        .expect("valid dot env regex")
});
static RE_ENV_INDEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?-u:\b)(?:process\.env|os\.environ|ENV|\$_ENV|\$_SERVER)\[(?-u:\s)*["']([^"'\r\n]+)["'](?-u:\s)*\]"#)
        .expect("valid index env regex")
});
static RE_ENV_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?-u:\b)(?:os\.getenv|os\.environ\.get|os\.Getenv|os\.LookupEnv|(?:std::)?env::var(?:_os)?|(?:option_)?env!|System\.getenv|ENV\.fetch|Deno\.env\.get|Environment\.GetEnvironmentVariable|getenv|env)\((?-u:\s)*["']([^"'\r\n]+)["']"#)
        .expect("valid call env regex")
});

// JSX / Template tags (unbounded `+` with Rust length guards to avoid
// multi-millisecond bounded-repetition NFA unrolling on cold CLI startup).
static RE_JSX_OPEN_TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"<([A-Za-z][A-Za-z0-9_.:-]*)(?-u:\s)+([^<>]+)/?>")
        .expect("valid JSX tag regex")
});
static RE_TAG_ATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"([A-Za-z_:@-][A-Za-z0-9_.:-]*)(?-u:\s)*=(?-u:\s)*(?:"([^"]*)"|'([^']*)'|\{["']([^"']*)["']\})"#)
        .expect("valid tag attr regex")
});
static RE_LIQUID_TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\{%-?(?-u:\s)*(render|include|section)(?-u:\s)+["']([^"']+)["']"#)
        .expect("valid Liquid tag regex")
});

// String literal scanning for high-signal literals
static RE_STRING_LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""([^"\\\r\n]+)"|'([^'\\\r\n]+)'|`([^`\\\r\n]+)`"#)
        .expect("valid string literal regex")
});

static RE_ERROR_LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?-u:\b)(?:Error|Err|Exception|ValueError|RuntimeError|TypeError|errors\.New|anyhow!|bail!|panic!)\((?-u:\s)*["']([^"'\r\n]+)["']"#)
        .expect("valid error literal regex")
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
    scan_sql_text(content, seq_order, 0, None, &mut facts);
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
        } else if let Some((parent, kind)) = current_root {
            if brace_depth > 0 {
                if let Some(caps) = RE_GQL_FIELD.captures(trimmed) {
                    facts.schemas.push(SchemaFact {
                        kind,
                        name: caps[1].to_owned(),
                        parent: Some(parent.to_owned()),
                        detail: None,
                        seq_order: None,
                        line: line_no,
                    });
                }
            }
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

/// Populate [`FileFacts`] in a single in-memory pass over a code or document file.
#[must_use]
pub fn extract_code_facts(
    rel_path: &str,
    language: &str,
    source: &str,
    nodes: &[ExtractedNode],
    refs: &[ExtractedRef],
) -> FileFacts {
    let mut facts = FileFacts::new(FileId::INVALID, rel_path, language);
    let scopes = build_scope_index(nodes);
    let seq_order = migration_seq_from_path(rel_path);

    // 1. Exported HTTP method functions (Next.js / SvelteKit / Remix handlers)
    //    and AST-attached decorators -> AttrFact.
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
                ) {
                    if seen_attrs.insert((attr.line, attr.name.clone())) {
                        facts.attrs.push(attr);
                    }
                }
            }
        }
    }

    // 2. Single linear scan over lines for imports, attributes, calls, tags,
    //    env-var reads (key-only), SQL strings, and high-signal literals.
    let mut seen_imports: HashSet<(u32, String)> = HashSet::new();
    let mut seen_literals: HashSet<(u32, LiteralKind, String)> = HashSet::new();
    let mut in_go_import_block = false;
    let is_go = language == "go";
    let is_py = language == "python";
    let is_rs = language == "rust";
    let is_cs = language == "csharp";
    let is_rb = language == "ruby";
    let is_js_like = matches!(
        language,
        "typescript" | "tsx" | "javascript" | "jsx" | "arkts" | "svelte" | "vue" | "astro"
    );
    let is_markup = matches!(
        language,
        "tsx" | "jsx" | "svelte" | "vue" | "astro" | "liquid" | "razor" | "cfml"
    );
    let is_sql_query = language == "cfquery";

    let lines: Vec<&str> = source.lines().collect();
    let mut pending_js_import: Option<(u32, String)> = None;
    for (idx, &raw_line) in lines.iter().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let enclosing = enclosing_symbol_at(&scopes, line_no);

        // --- Imports ---
        if is_js_like {
            if let Some((start_line, mut buf)) = pending_js_import.take() {
                buf.push(' ');
                buf.push_str(trimmed);
                if let Some(caps) = RE_JS_IMPORT_FROM.captures(&buf) {
                    let spec = caps[1].trim();
                    let module_path = caps[2].to_owned();
                    if seen_imports.insert((start_line, module_path.clone())) {
                        let (imported_names, alias, is_default) = parse_js_import_spec(spec);
                        facts.imports.push(ImportFact {
                            module_path,
                            imported_names,
                            alias,
                            is_default,
                            line: start_line,
                        });
                    }
                } else if buf.len() < 2048 && !trimmed.contains(';') {
                    pending_js_import = Some((start_line, buf));
                }
            } else if let Some(caps) = RE_JS_IMPORT_FROM.captures(raw_line) {
                let spec = caps[1].trim();
                let module_path = caps[2].to_owned();
                if seen_imports.insert((line_no, module_path.clone())) {
                    let (imported_names, alias, is_default) = parse_js_import_spec(spec);
                    facts.imports.push(ImportFact {
                        module_path,
                        imported_names,
                        alias,
                        is_default,
                        line: line_no,
                    });
                }
            } else if trimmed.starts_with("import ")
                && trimmed.contains('{')
                && !trimmed.contains(" from ")
                && !trimmed.ends_with(';')
            {
                pending_js_import = Some((line_no, trimmed.to_owned()));
            } else if let Some(caps) = RE_JS_REQUIRE.captures(raw_line) {
                let lhs = caps[1].trim();
                let module_path = caps[2].to_owned();
                if seen_imports.insert((line_no, module_path.clone())) {
                    let (imported_names, alias, is_default) = parse_js_import_spec(lhs);
                    facts.imports.push(ImportFact {
                        module_path,
                        imported_names,
                        alias,
                        is_default,
                        line: line_no,
                    });
                }
            }
        } else if is_py {
            if let Some(caps) = RE_PY_FROM_IMPORT.captures(raw_line) {
                let module_path = caps[1].to_owned();
                if seen_imports.insert((line_no, module_path.clone())) {
                    let names: Vec<String> = caps[2]
                        .split('#')
                        .next()
                        .unwrap_or("")
                        .split(',')
                        .map(|s| {
                            s.split_whitespace()
                                .next()
                                .unwrap_or("")
                                .trim_matches(|c| c == '(' || c == ')')
                                .to_owned()
                        })
                        .filter(|s| !s.is_empty())
                        .collect();
                    facts.imports.push(ImportFact {
                        module_path,
                        imported_names: names,
                        alias: None,
                        is_default: false,
                        line: line_no,
                    });
                }
            } else if let Some(caps) = RE_PY_IMPORT.captures(raw_line) {
                let module_path = caps[1].to_owned();
                if seen_imports.insert((line_no, module_path.clone())) {
                    facts.imports.push(ImportFact {
                        module_path,
                        imported_names: Vec::new(),
                        alias: caps.get(2).map(|m| m.as_str().to_owned()),
                        is_default: true,
                        line: line_no,
                    });
                }
            }
        } else if is_go {
            if trimmed.starts_with("import (") || trimmed == "import(" {
                in_go_import_block = true;
            } else if in_go_import_block && trimmed.starts_with(')') {
                in_go_import_block = false;
            } else if in_go_import_block || trimmed.starts_with("import ") {
                if let Some(caps) = RE_GO_IMPORT.captures(raw_line) {
                    let module_path = caps[2].to_owned();
                    if seen_imports.insert((line_no, module_path.clone())) {
                        facts.imports.push(ImportFact {
                            module_path,
                            imported_names: Vec::new(),
                            alias: caps.get(1).map(|m| m.as_str().to_owned()),
                            is_default: true,
                            line: line_no,
                        });
                    }
                }
            }
        } else if is_rs {
            if let Some(caps) = RE_RUST_USE.captures(raw_line) {
                let path_expr = caps[1].trim().to_owned();
                if seen_imports.insert((line_no, path_expr.clone())) {
                    facts.imports.push(ImportFact {
                        module_path: path_expr,
                        imported_names: Vec::new(),
                        alias: None,
                        is_default: false,
                        line: line_no,
                    });
                }
            }
        }

        // --- Attributes / Decorators (Python, Java, Kotlin, TS, Rust, C#, PHP) ---
        if let Some(caps) = RE_AT_DECORATOR.captures(raw_line) {
            let name = caps[1].to_owned();
            if seen_attrs.insert((line_no, name.clone())) {
                let raw_args = caps.get(2).map_or("", |m| m.as_str());
                let (args, named_args) = parse_attr_args(raw_args);
                let (target_sym, attr_enclosing) =
                    next_decorated_symbol(nodes, line_no, enclosing.clone());
                facts.attrs.push(AttrFact {
                    name,
                    args,
                    named_args,
                    target_symbol: target_sym,
                    enclosing_symbol: attr_enclosing,
                    line: line_no,
                });
            }
        } else if is_rs {
            if let Some(caps) = RE_RUST_ATTR.captures(raw_line) {
                let name = caps[1].to_owned();
                if seen_attrs.insert((line_no, name.clone())) {
                    let raw_args = caps.get(2).map_or("", |m| m.as_str());
                    let (args, named_args) = parse_attr_args(raw_args);
                    let (target_sym, attr_enclosing) =
                        next_decorated_symbol(nodes, line_no, enclosing.clone());
                    facts.attrs.push(AttrFact {
                        name,
                        args,
                        named_args,
                        target_symbol: target_sym,
                        enclosing_symbol: attr_enclosing,
                        line: line_no,
                    });
                }
            }
        } else if is_cs {
            if let Some(caps) = RE_CSHARP_ATTR.captures(raw_line) {
                let name = caps[1].to_owned();
                if seen_attrs.insert((line_no, name.clone())) {
                    let raw_args = caps.get(2).map_or("", |m| m.as_str());
                    let (args, named_args) = parse_attr_args(raw_args);
                    let (target_sym, attr_enclosing) =
                        next_decorated_symbol(nodes, line_no, enclosing.clone());
                    facts.attrs.push(AttrFact {
                        name,
                        args,
                        named_args,
                        target_symbol: target_sym,
                        enclosing_symbol: attr_enclosing,
                        line: line_no,
                    });
                }
            }
        }

        // --- Env var reads (key-only via EnvKeyOnly::strict_key) ---
        if raw_line.contains("env") || raw_line.contains("ENV") || raw_line.contains("Env") || raw_line.contains("SERVER") {
            if raw_line.contains(".env.") {
                for caps in RE_ENV_DOT.captures_iter(raw_line) {
                    push_env_read(&mut facts, &mut seen_literals, &caps[1], line_no, &enclosing);
                }
            }
            if raw_line.contains('[') {
                for caps in RE_ENV_INDEX.captures_iter(raw_line) {
                    push_env_read(&mut facts, &mut seen_literals, &caps[1], line_no, &enclosing);
                }
            }
            if raw_line.contains('(') {
                for caps in RE_ENV_CALL.captures_iter(raw_line) {
                    push_env_read(&mut facts, &mut seen_literals, &caps[1], line_no, &enclosing);
                }
            }
        }

        // --- Calls (builder routes, HTTP clients, middleware mounts, pub/sub, etc.) ---
        if !is_comment_only_line(trimmed) {
            extract_line_calls(raw_line, line_no, &enclosing, &mut facts.calls, &mut facts.literals, &mut seen_literals);
            if is_rb {
                if let Some(caps) = RE_RUBY_ROUTE.captures(raw_line) {
                    let callee = caps[1].to_owned();
                    let arg0 = strip_quotes(caps[2].trim()).to_owned();
                    facts.calls.push(CallFact {
                        receiver: None,
                        callee,
                        args: vec![arg0],
                        enclosing_symbol: enclosing.clone(),
                        assigned_to: None,
                        line: line_no,
                    });
                }
            }
        }

        // --- JSX / Template tags ---
        if is_markup && raw_line.contains('<') {
            for caps in RE_JSX_OPEN_TAG.captures_iter(raw_line) {
                let attr_blob = &caps[2];
                if attr_blob.len() > 400 {
                    continue;
                }
                let tag_name = caps[1].to_owned();
                let mut attrs = Vec::new();
                for ac in RE_TAG_ATTR.captures_iter(attr_blob) {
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
                        enclosing_symbol: enclosing.clone(),
                        line: line_no,
                    });
                }
            }
            if language == "liquid" {
                for caps in RE_LIQUID_TAG.captures_iter(raw_line) {
                    facts.tags.push(JsxOrTemplateTagFact {
                        tag_name: caps[1].to_owned(),
                        attrs: vec![("target".to_owned(), caps[2].to_owned())],
                        enclosing_symbol: enclosing.clone(),
                        line: line_no,
                    });
                }
            }
        }

        // --- High-signal string literals & embedded SQL ---
        if is_sql_query {
            scan_sql_text(raw_line, seq_order, line_no.saturating_sub(1), enclosing.as_deref(), &mut facts);
        } else if !is_comment_only_line(trimmed) {
            if raw_line.contains('(') && (raw_line.contains('"') || raw_line.contains('\'')) {
                for caps in RE_ERROR_LITERAL.captures_iter(raw_line) {
                    let val_str = &caps[1];
                    if !(3..=200).contains(&val_str.len()) {
                        continue;
                    }
                    let val = val_str.to_owned();
                    push_unique_literal(
                        &mut facts.literals,
                        &mut seen_literals,
                        LiteralKind::Generic,
                        val,
                        enclosing.clone(),
                        line_no,
                    );
                }
            }
            if raw_line.contains('"') || raw_line.contains('\'') || raw_line.contains('`') {
                for caps in RE_STRING_LITERAL.captures_iter(raw_line) {
                    let lit = caps
                        .get(1)
                        .or_else(|| caps.get(2))
                        .or_else(|| caps.get(3))
                        .map_or("", |m| m.as_str());
                    if !(2..=240).contains(&lit.len()) {
                        continue;
                    }
                    classify_string_literal(
                        lit,
                        line_no,
                        seq_order,
                        &enclosing,
                        &mut facts,
                        &mut seen_literals,
                    );
                }
            }
        }
    }

    // 3. Backfill imports from AST walker refs if not already captured.
    for r in refs {
        if r.edge_kind == EdgeKind::Imports
            && !r.target_name.is_empty()
            && seen_imports.insert((r.line, r.target_name.clone()))
        {
            facts.imports.push(ImportFact {
                module_path: r.target_name.clone(),
                imported_names: Vec::new(),
                alias: None,
                is_default: false,
                line: r.line,
            });
        }
    }

    facts
}

fn push_env_read(
    facts: &mut FileFacts,
    seen: &mut HashSet<(u32, LiteralKind, String)>,
    raw_key: &str,
    line: u32,
    enclosing: &Option<String>,
) {
    if let Ok(sanitized) = EnvKeyOnly::strict_key(raw_key, EnvAccessRole::Read, facts.file_id, line)
    {
        let key = sanitized.key().to_owned();
        if seen.insert((line, LiteralKind::EnvKey(EnvAccessRole::Read), key)) {
            facts
                .literals
                .push(LiteralFact::from_env_key(&sanitized, enclosing.clone()));
        }
    }
}

fn push_unique_literal(
    literals: &mut Vec<LiteralFact>,
    seen: &mut HashSet<(u32, LiteralKind, String)>,
    kind: LiteralKind,
    value: String,
    enclosing_symbol: Option<String>,
    line: u32,
) {
    if seen.insert((line, kind, value.clone())) {
        literals.push(LiteralFact {
            kind,
            value,
            enclosing_symbol,
            line,
        });
    }
}

fn classify_string_literal(
    lit: &str,
    line_no: u32,
    seq_order: Option<u32>,
    enclosing: &Option<String>,
    facts: &mut FileFacts,
    seen: &mut HashSet<(u32, LiteralKind, String)>,
) {
    let trimmed = lit.trim();
    if trimmed.is_empty() {
        return;
    }

    if trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("ws://")
        || trimmed.starts_with("wss://")
    {
        push_unique_literal(
            &mut facts.literals,
            seen,
            LiteralKind::HttpUrl,
            trimmed.to_owned(),
            enclosing.clone(),
            line_no,
        );
        return;
    }

    if looks_like_route_path(trimmed) {
        push_unique_literal(
            &mut facts.literals,
            seen,
            LiteralKind::RoutePath,
            trimmed.to_owned(),
            enclosing.clone(),
            line_no,
        );
        return;
    }

    // Embedded SQL DDL / DML inside code strings
    let upper = trimmed.to_ascii_uppercase();
    if upper.contains("CREATE TABLE")
        || upper.contains("ALTER TABLE")
        || upper.contains("DROP TABLE")
        || (upper.contains("SELECT ") && upper.contains(" FROM "))
        || upper.contains("INSERT INTO ")
        || upper.contains("DELETE FROM ")
    {
        scan_sql_text(
            trimmed,
            seq_order,
            line_no.saturating_sub(1),
            enclosing.as_deref(),
            facts,
        );
    }
}

fn looks_like_route_path(s: &str) -> bool {
    if !s.starts_with('/') || s.len() < 2 || s.len() > 160 {
        return false;
    }
    if s.starts_with("//") || s.starts_with("/*") || s.contains(' ') || s.contains('\t') {
        return false;
    }
    // Reject obvious filesystem extensions or regex-like fragments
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
            || matches!(
                b,
                b'/' | b'-' | b'_' | b'.' | b':' | b'{' | b'}' | b'*' | b'[' | b']' | b'?' | b'=' | b'&' | b'<' | b'>'
            )
    })
}

fn scan_sql_text(
    sql: &str,
    seq_order: Option<u32>,
    line_offset: u32,
    enclosing: Option<&str>,
    facts: &mut FileFacts,
) {
    let mut seen_tables: HashSet<(u32, String)> = HashSet::new();
    for (idx, line) in sql.lines().enumerate() {
        let line_no = line_offset.saturating_add(u32::try_from(idx + 1).unwrap_or(u32::MAX));
        let clean = line.split("--").next().unwrap_or(line);

        for caps in RE_SQL_CREATE.captures_iter(clean) {
            let table = caps[1].to_owned();
            facts.schemas.push(SchemaFact {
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
            facts.schemas.push(SchemaFact {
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
            facts.schemas.push(SchemaFact {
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
            if is_sql_keyword(&table) {
                continue;
            }
            if seen_tables.insert((line_no, table.clone())) {
                facts.literals.push(LiteralFact {
                    kind: LiteralKind::TableName,
                    value: table,
                    enclosing_symbol: enclosing.map(str::to_owned),
                    line: line_no,
                });
            }
        }
    }
}

fn is_sql_keyword(ident: &str) -> bool {
    matches!(
        ident.to_ascii_uppercase().as_str(),
        "SELECT" | "WHERE" | "SET" | "VALUES" | "AS" | "ON" | "AND" | "OR" | "NOT" | "NULL" | "TABLE"
    )
}

fn migration_seq_from_path(rel_path: &str) -> Option<u32> {
    let fname = rel_path.rsplit('/').next().unwrap_or(rel_path);
    RE_MIGRATION_SEQ
        .captures(fname)
        .and_then(|c| c[1].parse::<u32>().ok())
}

fn strip_line_comment(line: &str) -> &str {
    line.split("//").next().unwrap_or(line)
}

fn is_comment_only_line(trimmed: &str) -> bool {
    trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with('#') && !trimmed.starts_with("#[") && !trimmed.starts_with("#![")
        || trimmed.starts_with("--")
}

fn extract_line_calls(
    line: &str,
    line_no: u32,
    enclosing: &Option<String>,
    calls: &mut Vec<CallFact>,
    literals: &mut Vec<LiteralFact>,
    seen_literals: &mut HashSet<(u32, LiteralKind, String)>,
) {
    let assigned_to = RE_ASSIGN_CALL
        .captures(line)
        .or_else(|| RE_GO_SHORT_ASSIGN.captures(line))
        .map(|c| c[1].to_owned());

    let mut first_call = true;
    for caps in RE_CALL_SITE.captures_iter(line) {
        let Some(full) = caps.get(0) else {
            continue;
        };
        let callee = caps[2].to_owned();
        if is_control_flow_keyword(&callee) {
            continue;
        }
        // Skip function/method definitions (`fn foo(`, `def foo(`, `func foo(`, `function foo(`)
        if is_declaration_prefix(&line[..full.start()]) {
            continue;
        }
        let open_paren = full.end() - 1;
        let Some(arg_slice) = balanced_paren_inner(line, open_paren) else {
            continue;
        };
        let receiver = caps.get(1).map(|m| m.as_str().to_owned());
        let args = split_top_level_args(arg_slice);

        // Emit topic / WebSocket high-signal literals on matching calls.
        if let Some(first_arg) = args.first() {
            let lower_callee = callee.to_ascii_lowercase();
            if matches!(
                lower_callee.as_str(),
                "publish" | "subscribe" | "produce" | "consume" | "enqueue" | "send_to_queue"
            ) && !first_arg.is_empty()
            {
                push_unique_literal(
                    literals,
                    seen_literals,
                    LiteralKind::TopicName,
                    first_arg.clone(),
                    enclosing.clone(),
                    line_no,
                );
            } else if matches!(lower_callee.as_str(), "emit" | "broadcast") && !first_arg.is_empty()
            {
                push_unique_literal(
                    literals,
                    seen_literals,
                    LiteralKind::WebSocketEvent,
                    first_arg.clone(),
                    enclosing.clone(),
                    line_no,
                );
            }
        }

        calls.push(CallFact {
            receiver,
            callee,
            args,
            enclosing_symbol: enclosing.clone(),
            assigned_to: if first_call { assigned_to.clone() } else { None },
            line: line_no,
        });
        first_call = false;
    }
}

fn is_control_flow_keyword(ident: &str) -> bool {
    matches!(
        ident,
        "if" | "for"
            | "while"
            | "switch"
            | "match"
            | "catch"
            | "return"
            | "sizeof"
            | "typeof"
            | "fn"
            | "func"
            | "function"
            | "def"
            | "class"
            | "struct"
            | "enum"
            | "interface"
            | "trait"
    )
}

fn is_declaration_prefix(prefix: &str) -> bool {
    let trimmed = prefix.trim_end();
    if trimmed.ends_with('@') {
        return true;
    }
    let last_word = trimmed
        .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("");
    matches!(last_word, "fn" | "def" | "func" | "function" | "class" | "struct")
}

fn balanced_paren_inner(s: &str, open_idx: usize) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.get(open_idx) != Some(&b'(') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut escape = false;
    for (i, &b) in bytes.iter().enumerate().skip(open_idx) {
        if escape {
            escape = false;
            continue;
        }
        if let Some(q) = in_quote {
            if b == b'\\' {
                escape = true;
            } else if b == q {
                in_quote = None;
            }
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => in_quote = Some(b),
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&s[open_idx + 1..i]);
                }
            }
            _ => {}
        }
    }
    // Single-line open call (multiline arg list): capture up to end of line.
    Some(s[open_idx + 1..].trim())
}

fn split_top_level_args(arg_str: &str) -> Vec<String> {
    let trimmed = arg_str.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut escape = false;
    let bytes = trimmed.as_bytes();

    for (i, &b) in bytes.iter().enumerate() {
        if escape {
            escape = false;
            continue;
        }
        if let Some(q) = in_quote {
            if b == b'\\' {
                escape = true;
            } else if b == q {
                in_quote = None;
            }
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => in_quote = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                let piece = strip_quotes(trimmed[start..i].trim());
                if !piece.is_empty() {
                    out.push(piece.to_owned());
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let last = strip_quotes(trimmed[start..].trim());
    if !last.is_empty() {
        out.push(last.to_owned());
    }
    out
}

fn parse_attr_args(raw: &str) -> (Vec<String>, Vec<(String, String)>) {
    let mut positional = Vec::new();
    let mut named = Vec::new();
    for piece in split_top_level_args(raw) {
        if let Some((k, v)) = piece.split_once('=') {
            let key = k.trim();
            if !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                named.push((key.to_owned(), strip_quotes(v.trim()).to_owned()));
                continue;
            }
        }
        positional.push(piece);
    }
    (positional, named)
}

fn parse_decorator_text(
    raw: &str,
    target_symbol: Option<String>,
    enclosing_symbol: Option<String>,
    line: u32,
) -> Option<AttrFact> {
    let trimmed = raw.trim();
    let body = trimmed
        .strip_prefix("#![")
        .or_else(|| trimmed.strip_prefix("#["))
        .and_then(|s| s.strip_suffix(']'))
        .or_else(|| trimmed.strip_prefix('@'))
        .unwrap_or(trimmed)
        .trim();
    if body.is_empty() {
        return None;
    }
    let (name, args, named_args) = if let Some(open) = body.find('(') {
        let name = body[..open].trim().to_owned();
        let inner = body[open + 1..].trim().trim_end_matches(')');
        let (a, na) = parse_attr_args(inner);
        (name, a, na)
    } else {
        (body.to_owned(), Vec::new(), Vec::new())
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

fn parse_js_import_spec(spec: &str) -> (Vec<String>, Option<String>, bool) {
    let s = spec.trim();
    if let Some(rest) = s.strip_prefix("* as ") {
        return (Vec::new(), Some(rest.trim().to_owned()), true);
    }
    if s.starts_with('{') && s.ends_with('}') {
        let names = s[1..s.len() - 1]
            .split(',')
            .map(|p| p.split_whitespace().next().unwrap_or("").to_owned())
            .filter(|n| !n.is_empty())
            .collect();
        return (names, None, false);
    }
    if let Some((default_part, named_part)) = s.split_once(',') {
        let alias = Some(default_part.trim().to_owned());
        let (names, _, _) = parse_js_import_spec(named_part);
        return (names, alias, true);
    }
    (Vec::new(), Some(s.to_owned()), true)
}

fn strip_quotes(s: &str) -> &str {
    let bytes = s.as_bytes();
    if bytes.len() >= 2 {
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if (first == b'"' && last == b'"')
            || (first == b'\'' && last == b'\'')
            || (first == b'`' && last == b'`')
        {
            return &s[1..s.len() - 1];
        }
    }
    s
}

struct ScopeEntry<'a> {
    start_line: u32,
    end_line: u32,
    name: &'a str,
}

fn build_scope_index(nodes: &[ExtractedNode]) -> Vec<ScopeEntry<'_>> {
    let mut scopes: Vec<ScopeEntry<'_>> = nodes
        .iter()
        .filter(|n| {
            !matches!(
                n.kind,
                NodeKind::File | NodeKind::Import | NodeKind::Export | NodeKind::Parameter
            ) && !n.name.is_empty()
        })
        .map(|n| ScopeEntry {
            start_line: n.span.start_line,
            end_line: n.span.end_line.max(n.span.start_line),
            name: n.name.as_str(),
        })
        .collect();
    scopes.sort_by_key(|s| (s.start_line, std::cmp::Reverse(s.end_line)));
    scopes
}

fn enclosing_symbol_at(scopes: &[ScopeEntry<'_>], line: u32) -> Option<String> {
    scopes
        .iter()
        .filter(|s| s.start_line <= line && line <= s.end_line)
        .min_by_key(|s| s.end_line.saturating_sub(s.start_line))
        .map(|s| s.name.to_owned())
}

fn parent_symbol_name(node: &ExtractedNode, nodes: &[ExtractedNode]) -> Option<String> {
    let pkey = node.parent_key.as_deref()?;
    nodes
        .iter()
        .find(|n| n.local_key == pkey && n.kind != NodeKind::File)
        .map(|n| n.name.clone())
}

fn next_decorated_symbol(
    nodes: &[ExtractedNode],
    attr_line: u32,
    fallback_enclosing: Option<String>,
) -> (Option<String>, Option<String>) {
    // Look for a declaration starting on or within 4 lines after the attribute.
    let target = nodes
        .iter()
        .filter(|n| {
            !matches!(
                n.kind,
                NodeKind::File | NodeKind::Import | NodeKind::Export | NodeKind::Parameter
            ) && n.span.start_line >= attr_line
                && n.span.start_line <= attr_line.saturating_add(4)
        })
        .min_by_key(|n| (n.span.start_line, n.span.start_col));

    match target {
        Some(t) => {
            let enc = parent_symbol_name(t, nodes).or(fallback_enclosing);
            (Some(t.name.clone()), enc)
        }
        None => (None, fallback_enclosing),
    }
}
