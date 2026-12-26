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

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use pano_contracts::{
    ImportBinding, ReexportFact,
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
static RE_SQL_STRING_OPEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)("""|'''|`)\s*\b(SELECT|INSERT|UPDATE|DELETE|WITH|CREATE|ALTER|DROP|BEGIN)\s"#)
        .expect("valid SQL string opening regex")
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
/// `EXISTS (SELECT 1 FROM members m WHERE ...)` inside a query-builder fragment. Upper case only:
/// this shape can stand anywhere in the text, so it needs a stronger sign than a statement head.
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

// Code import patterns
static RE_JS_IMPORT_FROM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*import\s+(?:type\s+)?(.+?)\s+from\s+["']([^"']+)["']"#)
        .expect("valid JS import regex")
});
static RE_JS_REQUIRE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*|\{[^}]+\})\s*=\s*require\(\s*["']([^"']+)["']\s*\)"#)
        .expect("valid JS require regex")
});
static RE_JS_BINDINGS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^\s*import\s+(?:type\s+)?([^'"`;()=]+?)\s+from\s+["']([^"']+)["']|(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*|\{[^{}=]+\})\s*=\s*require\(\s*["']([^"']+)["']\s*\)"#)
        .expect("valid JS bindings regex")
});
static RE_JS_EXPORT_FROM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^\s*export\s+(?:type\s+)?(\*(?:\s+as\s+[A-Za-z_$][A-Za-z0-9_$]*)?|\{[^'"`;()=]*?\})\s+from\s+["']([^"']+)["']"#)
        .expect("valid JS export-from regex")
});
static RE_JS_LOCAL_EXPORT_LIST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^\s*export\s+(?:type\s+)?\{([^'"`;()=]*?)\}[ \t]*(?:;|$|//)"#)
        .expect("valid JS local export list regex")
});
static RE_JS_LAZY_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:React\.)?(?:lazy|dynamic)\s*\([^;\n]*?\bimport\(\s*["'`]([^"'`\n$]+)["'`]\s*\)(?:[^;\n]*?\.then\([^;\n]*?default\s*:\s*[A-Za-z_$][A-Za-z0-9_$]*\.([A-Za-z_$][A-Za-z0-9_$]*))?"#)
        .expect("valid JS lazy import regex")
});
static RE_JS_ASSIGN_DYN_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*|\{[^{}=]+\})(?:\s*:[^=!<>=\n;]+)?\s*(?:\?\?|\|\|)?=\s*(?:await\s+)?import\(\s*["'`]([^"'`\n$]+)["'`]\s*\)"#)
        .expect("valid JS assigned dynamic import regex")
});
static RE_JS_ASSIGN_DYN_IMPORT_PROP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*:[^=!<>=\n;]+)?\s*=\s*\(*\s*await\s+import\(\s*["'`]([^"'`\n$]+)["'`]\s*\)\s*\)*\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)"#)
        .expect("valid JS assigned dynamic import prop regex")
});
static RE_JS_EXPR_AWAIT_IMPORT_PROP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\(+\s*await\s+import\(\s*["'`]([^"'`\n$]+)["'`]\s*\)\s*\)+\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)"#)
        .expect("valid JS expr await import prop regex")
});
static RE_JS_EXPR_AWAIT_SAVED_PROP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\(+\s*await\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(\(\s*\))?\s*\)+\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)"#)
        .expect("valid JS expr await saved prop regex")
});
static RE_JS_ARROW_LOADER_DYN_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)(?:(?:const|let|var)\s+)?\b([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*:[^=!<>=\n;]+)?\s*=\s*(?:async\s*)?\(\s*\)\s*=>\s*(?:\{\s*return\s+)?(?:await\s+)?import\(\s*["'`]([^"'`\n$]+)["'`]\s*\)"#)
        .expect("valid JS arrow loader dynamic import regex")
});
static RE_JS_FN_LOADER_DYN_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?ms)\b(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(\s*\)\s*\{\s*return\s+(?:await\s+)?import\(\s*["'`]([^"'`\n$]+)["'`]\s*\)"#)
        .expect("valid JS function loader dynamic import regex")
});
static RE_JS_SAVED_LOADER_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)(?:(?:const|let|var)\s+)?\b([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*:[^=!<>=\n;]+)?\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\(\s*\)"#)
        .expect("valid JS saved loader call regex")
});
static RE_JS_AWAIT_SAVED_PROMISE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*|\{[^{}=]+\})(?:\s*:[^=!<>=\n;]+)?\s*(?:\?\?|\|\|)?=\s*await\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(\(\s*\))?"#)
        .expect("valid JS await saved promise regex")
});
static RE_JS_DESTRUCTURE_IDENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)(?:const|let|var)\s+(\{[^{}=]+\})(?:\s*:[^=!<>=\n;]+)?\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:;|$|\n)"#)
        .expect("valid JS destructure ident regex")
});
static RE_JS_AWAIT_SAVED_PROMISE_PROP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)(?:(?:const|let|var)\s+)?\b([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*:[^=!<>=\n;]+)?\s*=\s*\(+\s*await\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(\(\s*\))?\s*\)+\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)"#)
        .expect("valid JS await saved promise prop regex")
});
static RE_JS_DYN_IMPORT_THEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\bimport\(\s*["'`]([^"'`\n$]+)["'`]\s*\)\s*\.\s*then\s*\(\s*(?:async\s+)?(?:function\s*\(\s*|\(\s*)?([A-Za-z_$][A-Za-z0-9_$]*|\{[^{}=]+\})"#)
        .expect("valid JS dynamic import then regex")
});
static RE_JS_IDENT_THEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*then\s*\(\s*(?:async\s+)?(?:function\s*\(\s*|\(\s*)?([A-Za-z_$][A-Za-z0-9_$]*|\{[^{}=]+\})"#)
        .expect("valid JS promise variable then regex")
});
static RE_JS_LOADER_THEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(\s*\)\s*\.\s*then\s*\(\s*(?:async\s+)?(?:function\s*\(\s*|\(\s*)?([A-Za-z_$][A-Za-z0-9_$]*|\{[^{}=]+\})"#)
        .expect("valid JS loader then regex")
});
static RE_JS_PROMISE_ALL_AWAIT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?ms)(?:(?:const|let|var)\s+)?\[([^\[\]=]+)\](?:\s*:[^=!<>=\n;]+)?\s*=\s*await\s+Promise\.all\s*\(\s*\[([^\[\]]+)\]\s*\)"#)
        .expect("valid JS Promise.all await regex")
});
static RE_JS_PROMISE_ALL_THEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)Promise\.all\s*\(\s*\[([^\[\]]+)\]\s*\)\s*\.\s*then\s*\(\s*(?:async\s+)?(?:function\s*)?\(\s*\[([^\[\]]+)\]"#)
        .expect("valid JS Promise.all then regex")
});
static RE_PY_MODULE_USEFIXTURES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^pytestmark\b[^\n]*?\busefixtures\s*\(([^)]*)\)")
        .expect("valid Python pytestmark usefixtures regex")
});
static RE_PY_CLASS_USEFIXTURES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^([ \t]+)pytestmark\b[^\n]*?\busefixtures\s*\(([^)]*)\)")
        .expect("valid Python class pytestmark usefixtures regex")
});
static RE_PY_CLASS_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([ \t]*)class[ \t]+([A-Za-z_][A-Za-z0-9_]*)\b")
        .expect("valid Python class header regex")
});
static RE_JS_BARE_DYN_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\bimport\(\s*["'`]([^"'`\n$]+)["'`]\s*\)"#)
        .expect("valid JS bare dynamic import regex")
});
static RE_JS_DEFAULT_DECL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*export\s+default\s+(?:async\s+)?(?:function\*?|class)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b")
        .expect("valid JS default decl regex")
});
static RE_JS_DEFAULT_IDENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*export\s+default\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*;?\s*(?://.*)?$")
        .expect("valid JS default ident regex")
});
static RE_JS_AS_DEFAULT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*export\s*\{[^}]*\b([A-Za-z_$][A-Za-z0-9_$]*)\s+as\s+default\b[^}]*\}[ \t]*(?:;|$|//)")
        .expect("valid JS as default regex")
});
static RE_CJS_DEFAULT_EXPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*(?:module\.exports|exports\.default)\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*;?\s*(?://.*)?$")
        .expect("valid CJS default export regex")
});
static RE_PY_BINDINGS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*from[ \t]+([A-Za-z0-9_.]+)[ \t]+import[ \t]+(\([^()]*\)|[^\n]+)")
        .expect("valid Python bindings regex")
});
static RE_PY_IMPORT_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*import[ \t]+([A-Za-z0-9_.]+)(?:[ \t]+as[ \t]+([A-Za-z_][A-Za-z0-9_]*))?")
        .expect("valid Python import line regex")
});
static RE_PY_ALL_ITEM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["']([A-Za-z_][A-Za-z0-9_]*)["']"#)
        .expect("valid Python __all__ item regex")
});
static RE_PY_STR_LIST_VAR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*(.+)$"#)
        .expect("valid Python list var regex")
});
static RE_PY_EXPR_IDENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:\*\s*|\+\s*|^)([A-Za-z_][A-Za-z0-9_]*)\b"#)
        .expect("valid Python expr ident regex")
});
static RE_CJS_OBJECT_EXPORTS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?ms)\bmodule\.exports\s*=\s*\{([^{};]*)\}"#)
        .expect("valid CJS object exports regex")
});
static RE_CJS_PROP_EXPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^\s*(?:module\.)?exports\.([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:;|$|//)"#)
        .expect("valid CJS property export regex")
});
static RE_PY_TOP_ALIAS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:#.*)?$"#)
        .expect("valid Python top-level alias regex")
});

/// Split Python source into logical statements (joining balanced `(...)`, `[...]`, `{...}`
/// continuations), returning `(indent, trimmed_stmt)` while skipping comments and `def`/`class`
/// bodies so function-local variables cannot spoof module `__all__`.
fn py_module_statements(source: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut buf_indent = 0usize;
    let mut depth: i32 = 0;
    let mut skip_indent: Option<usize> = None;

    for raw_line in source.lines() {
        let trimmed_start = raw_line.trim_start_matches([' ', '\t']);
        let indent = raw_line.len() - trimmed_start.len();
        // Strip inline `#` comment outside quotes.
        let mut code = String::with_capacity(trimmed_start.len());
        let mut in_quote: Option<char> = None;
        let mut escaped = false;
        for ch in trimmed_start.chars() {
            if let Some(q) = in_quote {
                code.push(ch);
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == q {
                    in_quote = None;
                }
            } else if ch == '#' {
                break;
            } else {
                if ch == '\'' || ch == '"' {
                    in_quote = Some(ch);
                }
                code.push(ch);
            }
        }
        let code_trim = code.trim();
        if code_trim.is_empty() {
            continue;
        }
        if depth == 0 {
            if let Some(si) = skip_indent {
                if indent > si {
                    continue;
                }
                skip_indent = None;
            }
            if code_trim.starts_with("def ")
                || code_trim.starts_with("async def ")
                || code_trim.starts_with("class ")
            {
                skip_indent = Some(indent);
                continue;
            }
            buf_indent = indent;
        }
        if !buf.is_empty() {
            buf.push(' ');
        }
        buf.push_str(code_trim);
        let mut q2: Option<char> = None;
        let mut esc2 = false;
        for ch in code_trim.chars() {
            if let Some(q) = q2 {
                if esc2 {
                    esc2 = false;
                } else if ch == '\\' {
                    esc2 = true;
                } else if ch == q {
                    q2 = None;
                }
            } else {
                match ch {
                    '\'' | '"' => q2 = Some(ch),
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' => depth = (depth - 1).max(0),
                    _ => {}
                }
            }
        }
        if depth == 0 {
            out.push((buf_indent, std::mem::take(&mut buf)));
        }
    }
    if !buf.is_empty() {
        out.push((buf_indent, buf));
    }
    out
}

fn eval_py_str_list_expr(expr: &str, list_vars: &HashMap<String, Vec<String>>) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_unique = |s: String| {
        if !out.contains(&s) {
            out.push(s);
        }
    };
    // 1. All quoted identifier literals in the expression (`["a"] + ["b"]`, `("a", "b")`, etc.).
    for caps in RE_PY_ALL_ITEM.captures_iter(expr) {
        push_unique(caps[1].to_owned());
    }
    // 2. Strip quoted literals, then expand any referenced static list variable (`*_x`, `+ _x`, `_x`).
    let stripped = RE_PY_ALL_ITEM.replace_all(expr, " ");
    for caps in RE_PY_EXPR_IDENT.captures_iter(&stripped) {
        let ident = &caps[1];
        if let Some(vals) = list_vars.get(ident) {
            for v in vals {
                push_unique(v.clone());
            }
        }
    }
    out
}

fn extract_py_all(source: &str) -> Option<Vec<String>> {
    if !source.contains("__all__") {
        return None;
    }
    let stmts = py_module_statements(source);
    let mut list_vars: HashMap<String, Vec<String>> = HashMap::new();
    let mut found_all = false;
    let mut names: Vec<String> = Vec::new();
    let push_many = |dst: &mut Vec<String>, items: Vec<String>| {
        for item in items {
            if !dst.contains(&item) {
                dst.push(item);
            }
        }
    };

    for (indent, stmt) in stmts {
        if let Some(rest) = stmt.strip_prefix("__all__") {
            let rest = rest.trim_start();
            if let Some(rhs) = rest.strip_prefix("+=") {
                found_all = true;
                push_many(&mut names, eval_py_str_list_expr(rhs.trim(), &list_vars));
                continue;
            }
            if let Some(after_dot) = rest.strip_prefix('.') {
                if let Some(inner) = after_dot
                    .strip_prefix("extend(")
                    .and_then(|s| s.strip_suffix(')'))
                {
                    found_all = true;
                    push_many(&mut names, eval_py_str_list_expr(inner.trim(), &list_vars));
                    continue;
                }
                if let Some(inner) = after_dot
                    .strip_prefix("append(")
                    .and_then(|s| s.strip_suffix(')'))
                {
                    found_all = true;
                    push_many(&mut names, eval_py_str_list_expr(inner.trim(), &list_vars));
                    continue;
                }
                if let Some(inner) = after_dot
                    .strip_prefix("insert(")
                    .and_then(|s| s.strip_suffix(')'))
                {
                    found_all = true;
                    // `__all__.insert(idx, "b")` — second arg is the exported name.
                    let arg = inner.split_once(',').map_or(inner, |(_, r)| r);
                    push_many(&mut names, eval_py_str_list_expr(arg.trim(), &list_vars));
                    continue;
                }
                if let Some(inner) = after_dot
                    .strip_prefix("remove(")
                    .and_then(|s| s.strip_suffix(')'))
                {
                    if indent == 0 {
                        for rem in eval_py_str_list_expr(inner.trim(), &list_vars) {
                            names.retain(|n| n != &rem);
                        }
                    }
                    continue;
                }
            }
            // Slice assignment: `__all__[1:1] = ["b"]`, `__all__[:] = [...]`, `__all__[len(__all__):] = [...]`
            if rest.starts_with('[')
                && let Some(close_br) = rest.find(']')
            {
                let after_br = rest[close_br + 1..].trim_start();
                if let Some(rhs) = after_br.strip_prefix('=')
                    && !rhs.starts_with('=')
                {
                    found_all = true;
                    let slice_spec = rest[1..close_br].trim();
                    let items = eval_py_str_list_expr(rhs.trim(), &list_vars);
                    if slice_spec == ":" && indent == 0 {
                        names = items;
                    } else {
                        push_many(&mut names, items);
                    }
                    continue;
                }
            }
            // Direct or annotated assignment: `__all__ = ...` / `__all__: list[str] = ...`
            if let Some(eq_idx) = rest.find('=')
                && !rest[eq_idx + 1..].starts_with('=')
                && (eq_idx == 0 || rest.starts_with(':'))
            {
                let rhs = rest[eq_idx + 1..].trim();
                found_all = true;
                let items = eval_py_str_list_expr(rhs, &list_vars);
                if indent == 0 {
                    names = items;
                } else {
                    push_many(&mut names, items);
                }
                continue;
            }
        } else if indent == 0
            && let Some(caps) = RE_PY_STR_LIST_VAR.captures(&stmt)
        {
            let var = caps[1].to_owned();
            let rhs = caps[2].trim();
            if rhs.starts_with(['[', '(']) || rhs.contains('+') {
                let vals = eval_py_str_list_expr(rhs, &list_vars);
                if !vals.is_empty() {
                    list_vars.insert(var, vals);
                }
            }
        }
    }

    if found_all { Some(names) } else { None }
}

fn extract_py_top_aliases(source: &str, facts: &mut FileFacts) {
    for caps in RE_PY_TOP_ALIAS.captures_iter(source) {
        let Some(full) = caps.get(0) else { continue };
        let lhs = caps[1].trim();
        let rhs = caps[2].trim();
        if lhs == rhs
            || lhs == "__all__"
            || matches!(rhs, "True" | "False" | "None" | "Ellipsis" | "NotImplemented")
        {
            continue;
        }
        let line = line_number_at_byte(source, full.start());
        if !facts
            .reexports
            .iter()
            .any(|rx| rx.module.is_none() && rx.exported == lhs && rx.imported == rhs)
        {
            facts.reexports.push(ReexportFact {
                module: None,
                imported: rhs.to_owned(),
                exported: lhs.to_owned(),
                line,
            });
        }
    }
}

static RE_RUST_USE_TREE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+([^;]+);").expect("valid Rust use tree regex")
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
    // The type arguments of a TypeScript call (`axios.get<User[]>(`) hold no parenthesis.
    Regex::new(r"(?:([A-Za-z_$][A-Za-z0-9_$.]*)(?:\.|::))?([A-Za-z_$][A-Za-z0-9_$]*)(?:<[A-Za-z_{\[][^<>()=;]*(?:<[^<>()=;]*>[^<>()=;]*)?>)?\(")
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
            let next_line = lines.get(idx + 1).copied().unwrap_or("");
            extract_line_calls(source, raw_line, next_line, line_no, &enclosing, &mut facts, &mut seen_literals);
            if is_rb {
                if let Some(caps) = RE_RUBY_ROUTE.captures(raw_line) {
                    let callee = caps[1].to_owned();
                    let arg0 = strip_quotes(caps[2].trim()).to_owned();
                    let call = CallFact {
                        receiver: None,
                        callee,
                        args: vec![arg0],
                        enclosing_symbol: enclosing.clone(),
                        assigned_to: None,
                        line: line_no,
                    };
                    facts.push_call(call, 1);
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

    for (first_line, sql) in multiline_sql_strings(source) {
        scan_sql_text(
            sql,
            seq_order,
            first_line - 1,
            enclosing_symbol_at(&scopes, first_line).as_deref(),
            &mut facts,
        );
    }

    facts.import_bindings = import_bindings(source, is_js_like, is_py, is_rs);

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

    if is_js_like {
        populate_js_module_surface(source, &mut facts);
        extract_js_dynamic_imports(source, &mut facts, &mut seen_imports);
    } else if is_py {
        facts.py_all = extract_py_all(source);
        extract_py_top_aliases(source, &mut facts);
        if source.contains("usefixtures") {
            extract_py_module_usefixtures(source, &mut facts.attrs);
        }
    }

    facts
}

fn line_number_at_byte(source: &str, byte_idx: usize) -> u32 {
    let count = source[..byte_idx.min(source.len())]
        .bytes()
        .filter(|&b| b == b'\n')
        .count();
    u32::try_from(count + 1).unwrap_or(u32::MAX)
}

/// Populate JS/TS module export surface (`default_export` and `reexports`, plus `imports` for
/// `export ... from` specifiers) from source text in a single regex pass.
pub fn populate_js_module_surface(source: &str, facts: &mut FileFacts) {
    let hydrated_from_raw = facts.import_bindings.is_empty() && facts.imports.is_empty();
    if hydrated_from_raw {
        facts.import_bindings = import_bindings(source, true, false, false);
    }

    facts.default_export = extract_js_default_export_name(source);

    let mut seen_imports: HashSet<(u32, String)> = facts
        .imports
        .iter()
        .map(|i| (i.line, i.module_path.clone()))
        .collect();

    for caps in RE_JS_EXPORT_FROM.captures_iter(source) {
        let Some(full) = caps.get(0) else { continue };
        let spec = caps[1].trim();
        let module_path = caps[2].trim().to_owned();
        let line = line_number_at_byte(source, full.start());

        if spec == "*" {
            facts.reexports.push(ReexportFact {
                module: Some(module_path.clone()),
                imported: "*".to_owned(),
                exported: "*".to_owned(),
                line,
            });
            if seen_imports.insert((line, module_path.clone())) {
                facts.imports.push(ImportFact {
                    module_path,
                    imported_names: vec!["*".to_owned()],
                    alias: None,
                    is_default: false,
                    line,
                });
            }
        } else if let Some(ns) = spec.strip_prefix("* as ") {
            let ns = ns.trim();
            if !ns.is_empty() {
                facts.reexports.push(ReexportFact {
                    module: Some(module_path.clone()),
                    imported: "*".to_owned(),
                    exported: ns.to_owned(),
                    line,
                });
                if seen_imports.insert((line, module_path.clone())) {
                    facts.imports.push(ImportFact {
                        module_path,
                        imported_names: Vec::new(),
                        alias: Some(ns.to_owned()),
                        is_default: false,
                        line,
                    });
                }
            }
        } else if spec.starts_with('{') && spec.ends_with('}') {
            let inner = &spec[1..spec.len() - 1];
            let mut imported_names = Vec::new();
            for item in inner.split(',') {
                let item = item.trim();
                let item = item.strip_prefix("type ").unwrap_or(item).trim();
                if item.is_empty() {
                    continue;
                }
                let (orig, exp) = item
                    .split_once(" as ")
                    .map_or((item, item), |(a, b)| (a.trim(), b.trim()));
                if !orig.is_empty() && !exp.is_empty() {
                    imported_names.push(orig.to_owned());
                    facts.reexports.push(ReexportFact {
                        module: Some(module_path.clone()),
                        imported: orig.to_owned(),
                        exported: exp.to_owned(),
                        line,
                    });
                }
            }
            if seen_imports.insert((line, module_path.clone())) {
                facts.imports.push(ImportFact {
                    module_path,
                    imported_names,
                    alias: None,
                    is_default: false,
                    line,
                });
            }
        }
    }

    for caps in RE_JS_LOCAL_EXPORT_LIST.captures_iter(source) {
        let Some(full) = caps.get(0) else { continue };
        let line = line_number_at_byte(source, full.start());
        for item in caps[1].split(',') {
            let item = item.trim();
            let item = item.strip_prefix("type ").unwrap_or(item).trim();
            if item.is_empty() {
                continue;
            }
            let (orig, exp) = item
                .split_once(" as ")
                .map_or((item, item), |(a, b)| (a.trim(), b.trim()));
            if !orig.is_empty() && !exp.is_empty() {
                facts.reexports.push(ReexportFact {
                    module: None,
                    imported: orig.to_owned(),
                    exported: exp.to_owned(),
                    line,
                });
            }
        }
    }

    for caps in RE_CJS_OBJECT_EXPORTS.captures_iter(source) {
        let Some(full) = caps.get(0) else { continue };
        let line = line_number_at_byte(source, full.start());
        for raw_item in caps[1].split(',') {
            let item = raw_item.trim();
            if item.is_empty() || item.starts_with("//") || item.starts_with("...") {
                continue;
            }
            let (exp, orig) = if let Some((k, v)) = item.split_once(':') {
                (k.trim(), v.trim())
            } else {
                (item, item)
            };
            let valid_id = |s: &str| {
                !s.is_empty()
                    && s.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
                    && s.chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '$')
            };
            if valid_id(exp)
                && valid_id(orig)
                && !matches!(
                    orig,
                    "true" | "false" | "null" | "undefined" | "function" | "class" | "async"
                )
                && !facts
                    .reexports
                    .iter()
                    .any(|rx| rx.module.is_none() && rx.exported == exp && rx.imported == orig)
            {
                facts.reexports.push(ReexportFact {
                    module: None,
                    imported: orig.to_owned(),
                    exported: exp.to_owned(),
                    line,
                });
            }
        }
    }

    for caps in RE_CJS_PROP_EXPORT.captures_iter(source) {
        let Some(full) = caps.get(0) else { continue };
        let exp = caps[1].trim();
        let orig = caps[2].trim();
        if !matches!(
            orig,
            "true" | "false" | "null" | "undefined" | "function" | "class" | "async"
        ) && !facts
            .reexports
            .iter()
            .any(|rx| rx.module.is_none() && rx.exported == exp && rx.imported == orig)
        {
            facts.reexports.push(ReexportFact {
                module: None,
                imported: orig.to_owned(),
                exported: exp.to_owned(),
                line: line_number_at_byte(source, full.start()),
            });
        }
    }

    if hydrated_from_raw {
        extract_js_dynamic_imports(source, facts, &mut seen_imports);
    }
}

/// Populate Python module import bindings, imports (with exact line numbers and `*` wildcards),
/// and `@pytest.fixture` attributes from raw source text when hydrating untouched files.
pub fn populate_py_module_surface(source: &str, facts: &mut FileFacts) {
    facts.py_all = extract_py_all(source);
    extract_py_top_aliases(source, facts);
    if facts.import_bindings.is_empty() {
        facts.import_bindings = import_bindings(source, false, true, false);
    }
    if facts.imports.is_empty() {
        for caps in RE_PY_BINDINGS.captures_iter(source) {
            let Some(full) = caps.get(0) else { continue };
            let module_path = caps[1].trim().to_owned();
            let line = line_number_at_byte(source, full.start());
            let mut imported_names = Vec::new();
            for item in caps[2]
                .lines()
                .flat_map(|l| l.split('#').next().unwrap_or("").split(','))
            {
                let item = item.trim().trim_matches(['(', ')']).trim();
                if item.is_empty() {
                    continue;
                }
                let (name, _local) = item.split_once(" as ").unwrap_or((item, item));
                let name = name.trim();
                if !name.is_empty() {
                    imported_names.push(name.to_owned());
                }
            }
            facts.imports.push(ImportFact {
                module_path,
                imported_names,
                alias: None,
                is_default: false,
                line,
            });
        }
        for caps in RE_PY_IMPORT_LINE.captures_iter(source) {
            let Some(full) = caps.get(0) else { continue };
            let module_path = caps[1].trim().to_owned();
            let alias = caps.get(2).map(|m| m.as_str().trim().to_owned());
            let line = line_number_at_byte(source, full.start());
            facts.imports.push(ImportFact {
                module_path,
                imported_names: Vec::new(),
                alias,
                is_default: false,
                line,
            });
        }
    }
    if facts.attrs.is_empty() && source.contains("fixture") {
        let lines: Vec<&str> = source.lines().collect();
        for (idx, raw_line) in lines.iter().enumerate() {
            let Some(caps) = RE_AT_DECORATOR.captures(raw_line) else {
                continue;
            };
            let name = caps[1].to_owned();
            let leaf = name.rsplit('.').next().unwrap_or(&name);
            if !matches!(leaf, "fixture" | "usefixtures") {
                continue;
            }
            let raw_args = caps.get(2).map_or("", |m| m.as_str());
            let (args, named_args) = parse_attr_args(raw_args);
            let mut target_sym = None;
            for next_line in lines.iter().skip(idx + 1).take(12) {
                let t = next_line.trim();
                if t.is_empty() || t.starts_with('#') || t.starts_with('@') {
                    continue;
                }
                let rest = t
                    .strip_prefix("async def ")
                    .or_else(|| t.strip_prefix("def "))
                    .or_else(|| t.strip_prefix("class "));
                if let Some(rest) = rest {
                    let fname = rest
                        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        .next()
                        .unwrap_or("");
                    if !fname.is_empty() {
                        target_sym = Some(fname.to_owned());
                    }
                }
                break;
            }
            facts.attrs.push(AttrFact {
                name,
                args,
                named_args,
                target_symbol: target_sym,
                enclosing_symbol: None,
                line: u32::try_from(idx + 1).unwrap_or(u32::MAX),
            });
        }
    }
    if source.contains("usefixtures") {
        extract_py_module_usefixtures(source, &mut facts.attrs);
    }
}

fn extract_py_module_usefixtures(source: &str, attrs: &mut Vec<AttrFact>) {
    for caps in RE_PY_MODULE_USEFIXTURES.captures_iter(source) {
        let Some(full) = caps.get(0) else { continue };
        let raw_args = caps.get(1).map_or("", |m| m.as_str());
        let (args, named_args) = parse_attr_args(raw_args);
        if args.is_empty() {
            continue;
        }
        let line = line_number_at_byte(source, full.start());
        let already = attrs.iter().any(|a| {
            a.line == line && a.target_symbol.as_deref() == Some("__module__") && a.args == args
        });
        if !already {
            attrs.push(AttrFact {
                name: "pytest.mark.usefixtures".to_owned(),
                args,
                named_args,
                target_symbol: Some("__module__".to_owned()),
                enclosing_symbol: None,
                line,
            });
        }
    }
    let lines: Vec<&str> = source.lines().collect();
    for caps in RE_PY_CLASS_USEFIXTURES.captures_iter(source) {
        let Some(full) = caps.get(0) else { continue };
        let indent = caps.get(1).map_or(0, |m| m.as_str().len());
        let raw_args = caps.get(2).map_or("", |m| m.as_str());
        let (args, named_args) = parse_attr_args(raw_args);
        if args.is_empty() {
            continue;
        }
        let line = line_number_at_byte(source, full.start());
        let mut enclosing_class: Option<String> = None;
        for idx in (0..line.saturating_sub(1) as usize).rev() {
            let l = lines[idx];
            let trimmed = l.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let l_indent = l.len() - l.trim_start_matches([' ', '\t']).len();
            if l_indent < indent {
                if let Some(cc) = RE_PY_CLASS_HEADER.captures(l) {
                    enclosing_class = Some(cc[2].to_owned());
                }
                break;
            }
        }
        let Some(class_name) = enclosing_class else {
            continue;
        };
        let already = attrs.iter().any(|a| {
            a.line == line && a.target_symbol.as_deref() == Some(class_name.as_str()) && a.args == args
        });
        if !already {
            attrs.push(AttrFact {
                name: "pytest.mark.usefixtures".to_owned(),
                args,
                named_args,
                target_symbol: Some(class_name),
                enclosing_symbol: None,
                line,
            });
        }
    }
}

/// Compute the 1-based inclusive `(decl_line, block_close_line)` lexical scope of a JS/TS
/// binding at `match_byte` when it sits inside a `{ ... }` block (function, method, or block).
/// Returns `None` for top-level declarations at brace depth 0.
fn enclosing_js_block_span(source: &str, match_byte: usize) -> Option<(u32, u32)> {
    let bytes = source.as_bytes();
    let mut i = 0usize;
    let mut stack: Vec<usize> = Vec::new();
    let mut active_open: Option<usize> = None;
    let mut quote: Option<u8> = None;
    let mut in_line_comment = false;
    let mut in_block_comment = false;

    while i < bytes.len() {
        if active_open.is_none() && i >= match_byte {
            active_open = stack.last().copied();
            active_open?;
        }
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                in_block_comment = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'/' {
                in_line_comment = true;
                i += 2;
                continue;
            }
            if bytes[i + 1] == b'*' {
                in_block_comment = true;
                i += 2;
                continue;
            }
        }
        match b {
            b'\'' | b'"' | b'`' => quote = Some(b),
            b'{' => stack.push(i),
            b'}' => {
                if let Some(open_pos) = stack.pop()
                    && active_open == Some(open_pos)
                {
                    let decl_line = line_number_at_byte(source, match_byte);
                    let close_line = line_number_at_byte(source, i).max(decl_line);
                    return Some((decl_line, close_line));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Compute the 1-based closing line of the `.then(...)` call starting at or after `search_from`.
fn enclosing_then_end_line(source: &str, search_from: usize, fallback_line: u32) -> u32 {
    let bytes = source.as_bytes();
    let Some(rel_then) = source[search_from..].find(".then") else {
        return fallback_line;
    };
    let after_then = search_from + rel_then + ".then".len();
    let Some(rel_open) = source[after_then..].find('(') else {
        return fallback_line;
    };
    let start = after_then + rel_open;
    let mut depth = 0usize;
    let mut i = start;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' | b'`' => quote = Some(b),
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return line_number_at_byte(source, i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    fallback_line
}

fn is_js_lhs_keyword(ident: &str) -> bool {
    matches!(
        ident,
        "return"
            | "await"
            | "throw"
            | "if"
            | "while"
            | "for"
            | "switch"
            | "case"
            | "yield"
            | "default"
            | "typeof"
            | "void"
            | "delete"
            | "new"
            | "export"
            | "import"
            | "const"
            | "let"
            | "var"
    )
}

fn bind_js_dynamic_lhs(
    lhs: &str,
    module_path: &str,
    line: u32,
    scope: Option<(u32, u32)>,
    facts: &mut FileFacts,
    seen_imports: &mut HashSet<(u32, String)>,
) {
    let lhs = lhs.trim();
    if lhs.starts_with('{') && lhs.ends_with('}') {
        let mut imported_names = Vec::new();
        for item in lhs[1..lhs.len() - 1].split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let (orig, local) = item
                .split_once(':')
                .or_else(|| item.split_once(" as "))
                .map_or((item, item), |(a, b)| (a.trim(), b.trim()));
            let local = local.split('=').next().unwrap_or(local).trim();
            if !orig.is_empty() && !local.is_empty() && !is_js_lhs_keyword(local) {
                imported_names.push(orig.to_owned());
                facts.import_bindings.push(ImportBinding {
                    local: local.to_owned(),
                    module: module_path.to_owned(),
                    exported: Some(orig.to_owned()),
                    scope_lines: scope,
                });
            }
        }
        if seen_imports.insert((line, module_path.to_owned())) {
            facts.imports.push(ImportFact {
                module_path: module_path.to_owned(),
                imported_names,
                alias: None,
                is_default: false,
                line,
            });
        }
    } else if !lhs.is_empty() && !is_js_lhs_keyword(lhs) {
        if seen_imports.insert((line, module_path.to_owned())) {
            facts.imports.push(ImportFact {
                module_path: module_path.to_owned(),
                imported_names: Vec::new(),
                alias: Some(lhs.to_owned()),
                is_default: false,
                line,
            });
        }
        facts.import_bindings.push(ImportBinding {
            local: lhs.to_owned(),
            module: module_path.to_owned(),
            exported: Some("*".to_owned()),
            scope_lines: scope,
        });
    }
}

fn resolve_promise_all_rhs_module(
    expr: &str,
    promise_vars: &HashMap<String, String>,
    loader_fns: &HashMap<String, String>,
) -> Option<String> {
    let trimmed = expr.trim();
    if let Some(caps) = RE_JS_BARE_DYN_IMPORT.captures(trimmed) {
        return Some(caps[1].trim().to_owned());
    }
    if let Some(m) = promise_vars.get(trimmed) {
        return Some(m.clone());
    }
    if let Some(head) = trimmed.strip_suffix(')').and_then(|s| s.trim_end().strip_suffix('(')) {
        if let Some(m) = loader_fns.get(head.trim()) {
            return Some(m.clone());
        }
    }
    None
}

fn extract_js_dynamic_imports(
    source: &str,
    facts: &mut FileFacts,
    seen_imports: &mut HashSet<(u32, String)>,
) {
    // 1. `const L = React.lazy(() => import('./Pg'))` / `lazy(...)` / `dynamic(...)`
    for caps in RE_JS_LAZY_IMPORT.captures_iter(source) {
        let Some(full) = caps.get(0) else { continue };
        let local = caps[1].trim().to_owned();
        let module_path = caps[2].trim().to_owned();
        let exported = caps
            .get(3)
            .map(|m| m.as_str().trim().to_owned())
            .unwrap_or_else(|| "default".to_owned());
        let line = line_number_at_byte(source, full.start());
        let scope = enclosing_js_block_span(source, full.start());
        if seen_imports.insert((line, module_path.clone())) {
            facts.imports.push(ImportFact {
                module_path: module_path.clone(),
                imported_names: Vec::new(),
                alias: Some(local.clone()),
                is_default: true,
                line,
            });
        }
        facts.import_bindings.push(ImportBinding {
            local,
            module: module_path,
            exported: Some(exported),
            scope_lines: scope,
        });
    }

    // 1b. Zero-arg loader functions returning `import('./v')`:
    // `const load = () => import('./v')` / `function load() { return import('./v'); }`
    let mut loader_fns: HashMap<String, String> = HashMap::new();
    for caps in RE_JS_ARROW_LOADER_DYN_IMPORT
        .captures_iter(source)
        .chain(RE_JS_FN_LOADER_DYN_IMPORT.captures_iter(source))
    {
        let Some(full) = caps.get(0) else { continue };
        let fn_name = caps[1].trim();
        let module_path = caps[2].trim().to_owned();
        if fn_name.is_empty() || is_js_lhs_keyword(fn_name) {
            continue;
        }
        loader_fns.insert(fn_name.to_owned(), module_path.clone());
        let line = line_number_at_byte(source, full.start());
        if seen_imports.insert((line, module_path.clone())) {
            facts.imports.push(ImportFact {
                module_path,
                imported_names: Vec::new(),
                alias: None,
                is_default: false,
                line,
            });
        }
    }

    // 2. `const m = await import('./h')`, `m = await import('./h')`, `const p = import('./h')`,
    // and `const { a, b: c } = await import('./h')`
    let mut promise_vars: HashMap<String, String> = HashMap::new();
    for caps in RE_JS_ASSIGN_DYN_IMPORT.captures_iter(source) {
        let Some(full) = caps.get(0) else { continue };
        let lhs = caps[1].trim();
        let module_path = caps[2].trim().to_owned();
        let line = line_number_at_byte(source, full.start());
        let scope = enclosing_js_block_span(source, full.start());
        if !lhs.starts_with('{') && !lhs.is_empty() && !is_js_lhs_keyword(lhs) && !full.as_str().contains("await") {
            promise_vars.insert(lhs.to_owned(), module_path.clone());
        }
        bind_js_dynamic_lhs(lhs, &module_path, line, scope, facts, seen_imports);
    }

    // 2a. Saved promise from calling a loader function without `await`: `const p = load()`
    if !loader_fns.is_empty() {
        for caps in RE_JS_SAVED_LOADER_CALL.captures_iter(source) {
            let Some(full) = caps.get(0) else { continue };
            if full.as_str().contains("await") {
                continue;
            }
            let lhs = caps[1].trim();
            let rhs_fn = caps[2].trim();
            if is_js_lhs_keyword(lhs) {
                continue;
            }
            let Some(module_path) = loader_fns.get(rhs_fn).cloned() else {
                continue;
            };
            promise_vars.insert(lhs.to_owned(), module_path.clone());
            let line = line_number_at_byte(source, full.start());
            let scope = enclosing_js_block_span(source, full.start());
            bind_js_dynamic_lhs(lhs, &module_path, line, scope, facts, seen_imports);
        }
    }

    // 2b. `const fn = (await import('./h')).lazyOnly` (and bare reassignment)
    for caps in RE_JS_ASSIGN_DYN_IMPORT_PROP.captures_iter(source) {
        let Some(full) = caps.get(0) else { continue };
        let local = caps[1].trim().to_owned();
        let module_path = caps[2].trim().to_owned();
        let prop = caps[3].trim().to_owned();
        if is_js_lhs_keyword(&local) || matches!(prop.as_str(), "then" | "catch" | "finally") {
            continue;
        }
        let line = line_number_at_byte(source, full.start());
        let scope = enclosing_js_block_span(source, full.start());
        if seen_imports.insert((line, module_path.clone())) {
            facts.imports.push(ImportFact {
                module_path: module_path.clone(),
                imported_names: vec![prop.clone()],
                alias: None,
                is_default: false,
                line,
            });
        }
        facts.import_bindings.push(ImportBinding {
            local,
            module: module_path,
            exported: Some(prop),
            scope_lines: scope,
        });
    }

    // 2b2. Awaiting a saved `import()` promise or zero-arg loader:
    // `const m = await p`, `m = await p`, `const { foo } = await p`, `const m = await load()`
    if !promise_vars.is_empty() || !loader_fns.is_empty() {
        for caps in RE_JS_AWAIT_SAVED_PROMISE.captures_iter(source) {
            let Some(full) = caps.get(0) else { continue };
            let lhs = caps[1].trim();
            let rhs = caps[2].trim();
            let is_call = caps.get(3).is_some();
            let module_path = if is_call {
                loader_fns.get(rhs).cloned()
            } else {
                promise_vars.get(rhs).cloned()
            };
            let Some(module_path) = module_path else {
                continue;
            };
            let line = line_number_at_byte(source, full.start());
            let scope = enclosing_js_block_span(source, full.start());
            bind_js_dynamic_lhs(lhs, &module_path, line, scope, facts, seen_imports);
        }

        // `const fn = (await p).foo` / `const fn = (await load()).foo`
        for caps in RE_JS_AWAIT_SAVED_PROMISE_PROP.captures_iter(source) {
            let Some(full) = caps.get(0) else { continue };
            let local = caps[1].trim().to_owned();
            let rhs = caps[2].trim();
            let is_call = caps.get(3).is_some();
            let prop = caps[4].trim().to_owned();
            if is_js_lhs_keyword(&local) || matches!(prop.as_str(), "then" | "catch" | "finally") {
                continue;
            }
            let module_path = if is_call {
                loader_fns.get(rhs).cloned()
            } else {
                promise_vars.get(rhs).cloned()
            };
            let Some(module_path) = module_path else {
                continue;
            };
            let line = line_number_at_byte(source, full.start());
            let scope = enclosing_js_block_span(source, full.start());
            if seen_imports.insert((line, module_path.clone())) {
                facts.imports.push(ImportFact {
                    module_path: module_path.clone(),
                    imported_names: vec![prop.clone()],
                    alias: None,
                    is_default: false,
                    line,
                });
            }
            facts.import_bindings.push(ImportBinding {
                local,
                module: module_path,
                exported: Some(prop),
                scope_lines: scope,
            });
        }
    }

    // 2b3. `const [m1, m2] = await Promise.all([import('./v1'), import('./v2')])`
    for caps in RE_JS_PROMISE_ALL_AWAIT.captures_iter(source) {
        let Some(full) = caps.get(0) else { continue };
        let lhs_elems = split_top_level_args(&caps[1]);
        let rhs_elems = split_top_level_args(&caps[2]);
        let line = line_number_at_byte(source, full.start());
        let scope = enclosing_js_block_span(source, full.start());
        for (lhs_el, rhs_el) in lhs_elems.iter().zip(rhs_elems.iter()) {
            let Some(module_path) =
                resolve_promise_all_rhs_module(rhs_el, &promise_vars, &loader_fns)
            else {
                continue;
            };
            bind_js_dynamic_lhs(lhs_el, &module_path, line, scope, facts, seen_imports);
        }
    }

    // 2c. `import('./h').then(m => m.lazyOnly())` and `import('./h').then(({ lazyOnly, a: b }) => ...)`
    // Callback bindings are lexically scoped to the `.then(...)` call's line span so multiple
    // `.then(m => ...)` calls in one file never collide across modules.
    let mut push_scoped_then_param = |module_path: String, param: &str, line: u32, end_line: u32| {
        let scope = Some((line, end_line.max(line)));
        if param.starts_with('{') && param.ends_with('}') {
            let mut imported_names = Vec::new();
            for item in param[1..param.len() - 1].split(',') {
                let item = item.trim();
                if item.is_empty() {
                    continue;
                }
                let (orig, local) = item
                    .split_once(':')
                    .or_else(|| item.split_once(" as "))
                    .map_or((item, item), |(a, b)| (a.trim(), b.trim()));
                let local = local.split('=').next().unwrap_or(local).trim();
                if !orig.is_empty() && !local.is_empty() {
                    imported_names.push(orig.to_owned());
                    facts.import_bindings.push(ImportBinding {
                        local: local.to_owned(),
                        module: module_path.clone(),
                        exported: Some(orig.to_owned()),
                        scope_lines: scope,
                    });
                }
            }
            if seen_imports.insert((line, module_path.clone())) {
                facts.imports.push(ImportFact {
                    module_path,
                    imported_names: Vec::new(),
                    alias: None,
                    is_default: false,
                    line,
                });
            }
        } else if !param.is_empty() {
            if seen_imports.insert((line, module_path.clone())) {
                facts.imports.push(ImportFact {
                    module_path: module_path.clone(),
                    imported_names: Vec::new(),
                    alias: None,
                    is_default: false,
                    line,
                });
            }
            facts.import_bindings.push(ImportBinding {
                local: param.to_owned(),
                module: module_path,
                exported: Some("*".to_owned()),
                scope_lines: scope,
            });
        }
    };

    for caps in RE_JS_DYN_IMPORT_THEN.captures_iter(source) {
        let Some(full) = caps.get(0) else { continue };
        let module_path = caps[1].trim().to_owned();
        let param = caps[2].trim();
        let line = line_number_at_byte(source, full.start());
        let end_line = enclosing_then_end_line(source, full.start(), line);
        push_scoped_then_param(module_path, param, line, end_line);
    }

    // 2d. Saved dynamic-import promise or loader: `p.then(m => ...)` / `load().then(m => ...)`
    if !promise_vars.is_empty() {
        for caps in RE_JS_IDENT_THEN.captures_iter(source) {
            let Some(full) = caps.get(0) else { continue };
            let var_name = caps[1].trim();
            let Some(module_path) = promise_vars.get(var_name).cloned() else {
                continue;
            };
            let param = caps[2].trim();
            let line = line_number_at_byte(source, full.start());
            let end_line = enclosing_then_end_line(source, full.start(), line);
            push_scoped_then_param(module_path, param, line, end_line);
        }
    }
    if !loader_fns.is_empty() {
        for caps in RE_JS_LOADER_THEN.captures_iter(source) {
            let Some(full) = caps.get(0) else { continue };
            let fn_name = caps[1].trim();
            let Some(module_path) = loader_fns.get(fn_name).cloned() else {
                continue;
            };
            let param = caps[2].trim();
            let line = line_number_at_byte(source, full.start());
            let end_line = enclosing_then_end_line(source, full.start(), line);
            push_scoped_then_param(module_path, param, line, end_line);
        }
    }

    // 2e. `Promise.all([import('./v1'), import('./v2')]).then(([m1, m2]) => ...)`
    for caps in RE_JS_PROMISE_ALL_THEN.captures_iter(source) {
        let Some(full) = caps.get(0) else { continue };
        let rhs_elems = split_top_level_args(&caps[1]);
        let lhs_elems = split_top_level_args(&caps[2]);
        let line = line_number_at_byte(source, full.start());
        let end_line = enclosing_then_end_line(source, full.start(), line);
        for (lhs_el, rhs_el) in lhs_elems.iter().zip(rhs_elems.iter()) {
            let Some(module_path) =
                resolve_promise_all_rhs_module(rhs_el, &promise_vars, &loader_fns)
            else {
                continue;
            };
            push_scoped_then_param(module_path, lhs_el.trim(), line, end_line);
        }
    }

    // 2f. Destructuring a previously bound dynamic-import namespace:
    // `const m = await import('./h'); const { foo, bar: baz } = m;`
    let ns_modules: HashMap<String, String> = facts
        .import_bindings
        .iter()
        .filter(|b| b.exported.as_deref() == Some("*") && b.scope_lines.is_none())
        .map(|b| (b.local.clone(), b.module.clone()))
        .collect();
    if !ns_modules.is_empty() {
        for caps in RE_JS_DESTRUCTURE_IDENT.captures_iter(source) {
            let Some(full) = caps.get(0) else { continue };
            let lhs = caps[1].trim();
            let rhs = caps[2].trim();
            let Some(module_path) = ns_modules.get(rhs).cloned() else {
                continue;
            };
            let line = line_number_at_byte(source, full.start());
            bind_js_dynamic_lhs(lhs, &module_path, line, None, facts, seen_imports);
        }
    }

    // 2g. Expression-level `(await import('./Chart')).Chart` or `(await p).Chart` used as a value
    // without variable assignment (e.g. `return (await import('./Chart')).Chart` or `dynamic(...)`).
    let mut emit_expr_await_prop = |module_path: String, prop: String, line: u32| {
        if matches!(prop.as_str(), "then" | "catch" | "finally") {
            return;
        }
        if seen_imports.insert((line, module_path.clone())) {
            facts.imports.push(ImportFact {
                module_path: module_path.clone(),
                imported_names: vec![prop.clone()],
                alias: None,
                is_default: false,
                line,
            });
        }
        let synth_local = format!("__await_prop_L{line}_{prop}");
        if !facts
            .import_bindings
            .iter()
            .any(|b| b.local == synth_local && b.module == module_path)
        {
            facts.import_bindings.push(ImportBinding {
                local: synth_local.clone(),
                module: module_path,
                exported: Some(prop),
                scope_lines: None,
            });
        }
        facts.call_hints.push(pano_contracts::SynthesizedCallHint {
            pack_id: "js-dynamic-import".to_owned(),
            rule_id: "await-import-prop".to_owned(),
            from: None,
            to: synth_local,
            label: "reference".to_owned(),
            line,
        });
    };
    for caps in RE_JS_EXPR_AWAIT_IMPORT_PROP.captures_iter(source) {
        let Some(full) = caps.get(0) else { continue };
        let module_path = caps[1].trim().to_owned();
        let prop = caps[2].trim().to_owned();
        let line = line_number_at_byte(source, full.start());
        emit_expr_await_prop(module_path, prop, line);
    }
    if !promise_vars.is_empty() || !loader_fns.is_empty() {
        for caps in RE_JS_EXPR_AWAIT_SAVED_PROP.captures_iter(source) {
            let Some(full) = caps.get(0) else { continue };
            let rhs = caps[1].trim();
            let is_call = caps.get(2).is_some();
            let prop = caps[3].trim().to_owned();
            let module_path = if is_call {
                loader_fns.get(rhs).cloned()
            } else {
                promise_vars.get(rhs).cloned()
            };
            if let Some(module_path) = module_path {
                let line = line_number_at_byte(source, full.start());
                emit_expr_await_prop(module_path, prop, line);
            }
        }
    }

    // 3. Any remaining bare `import('./chunk')` (e.g. side-effect, `Promise.all`, or `(await import('./h')).fn()`)
    let mut seen_dyn_ns: HashSet<String> = HashSet::new();
    for caps in RE_JS_BARE_DYN_IMPORT.captures_iter(source) {
        let Some(full) = caps.get(0) else { continue };
        let module_path = caps[1].trim().to_owned();
        let line = line_number_at_byte(source, full.start());
        if seen_imports.insert((line, module_path.clone())) {
            facts.imports.push(ImportFact {
                module_path: module_path.clone(),
                imported_names: Vec::new(),
                alias: None,
                is_default: false,
                line,
            });
        }
        if seen_dyn_ns.insert(module_path.clone()) {
            facts.import_bindings.push(ImportBinding {
                local: format!("__import({module_path})"),
                module: module_path,
                exported: Some("*".to_owned()),
                scope_lines: None,
            });
        }
    }
}

/// Extract the symbol name exported as the default export (ESM `export default` / `export { X as default }`
/// or CommonJS `module.exports = X` / `exports.default = X`) from JS/TS source text.
#[must_use]
pub fn extract_js_default_export_name(source: &str) -> Option<String> {
    if let Some(caps) = RE_JS_DEFAULT_DECL.captures(source) {
        return Some(caps[1].to_owned());
    }
    if let Some(caps) = RE_JS_DEFAULT_IDENT.captures(source) {
        let name = &caps[1];
        if !matches!(
            name,
            "true" | "false" | "null" | "undefined" | "new" | "function" | "class" | "async" | "void"
        ) {
            return Some(name.to_owned());
        }
    }
    if let Some(caps) = RE_JS_AS_DEFAULT.captures(source) {
        return Some(caps[1].to_owned());
    }
    if let Some(caps) = RE_CJS_DEFAULT_EXPORT.captures(source) {
        let name = &caps[1];
        if !matches!(
            name,
            "true" | "false" | "null" | "undefined" | "new" | "function" | "class" | "async" | "void"
        ) {
            return Some(name.to_owned());
        }
    }
    None
}

/// Every imported name with its alias resolved, also for imports that span lines.
fn import_bindings(source: &str, is_js_like: bool, is_py: bool, is_rs: bool) -> Vec<ImportBinding> {
    let mut out: Vec<ImportBinding> = Vec::new();
    let mut push = |local: &str, module: &str, exported: Option<&str>| {
        let local = local.trim();
        if !local.is_empty() {
            out.push(ImportBinding {
                local: local.to_owned(),
                module: module.trim().to_owned(),
                exported: exported.map(|e| e.trim().to_owned()),
                scope_lines: None,
            });
        }
    };
    if is_js_like {
        for caps in RE_JS_BINDINGS.captures_iter(source) {
            let Some(full) = caps.get(0) else { continue };
            let is_require = caps.get(3).is_some();
            let (Some(spec), Some(module)) = (caps.get(1).or(caps.get(3)), caps.get(2).or(caps.get(4))) else {
                continue;
            };
            let scope = if is_require {
                enclosing_js_block_span(source, full.start())
            } else {
                None
            };
            let (default_part, named) = match spec.as_str().split_once('{') {
                Some((d, n)) => (d, n.trim_end().trim_end_matches('}')),
                None => (spec.as_str(), ""),
            };
            let mut push_scoped = |local: &str, module: &str, exported: Option<&str>| {
                let local = local.trim();
                if !local.is_empty() {
                    out.push(ImportBinding {
                        local: local.to_owned(),
                        module: module.trim().to_owned(),
                        exported: exported.map(|e| e.trim().to_owned()),
                        scope_lines: scope,
                    });
                }
            };
            for name in default_part.split(',') {
                let name = name.trim();
                if let Some(ns) = name.strip_prefix("* as ") {
                    push_scoped(ns, module.as_str(), Some("*"));
                } else {
                    push_scoped(name, module.as_str(), None);
                }
            }
            for item in named.split(',') {
                let item = item.trim();
                let item = item.strip_prefix("type ").unwrap_or(item);
                let (name, local) = item.split_once(" as ").or_else(|| item.split_once(':')).unwrap_or((item, item));
                push_scoped(local, module.as_str(), Some(name));
            }
        }
    } else if is_py {
        for caps in RE_PY_BINDINGS.captures_iter(source) {
            for item in caps[2].lines().flat_map(|l| l.split('#').next().unwrap_or("").split(',')) {
                let item = item.trim().trim_matches(['(', ')']).trim();
                let (name, local) = item.split_once(" as ").unwrap_or((item, item));
                push(local, &caps[1], Some(name));
            }
        }
        for caps in RE_PY_IMPORT_LINE.captures_iter(source) {
            if let Some(alias) = caps.get(2) {
                push(alias.as_str(), &caps[1], None);
            } else if !caps[1].contains('.') {
                push(&caps[1], &caps[1], None);
            }
        }
    } else if is_rs {
        for caps in RE_RUST_USE_TREE.captures_iter(source) {
            rust_use_bindings("", &caps[1], &mut push);
        }
    }
    out
}

/// Bindings of one Rust use tree: `a::{b, c as d, e::f}`.
fn rust_use_bindings(prefix: &str, tree: &str, push: &mut impl FnMut(&str, &str, Option<&str>)) {
    let tree = tree.trim();
    let join = |segment: &str| {
        if prefix.is_empty() {
            segment.to_owned()
        } else {
            format!("{prefix}::{segment}")
        }
    };
    if let Some((head, group)) = tree.split_once('{') {
        let head = join(head.trim().trim_end_matches("::"));
        let head = head.trim_end_matches("::");
        for item in split_top_level_args(group.trim_end().trim_end_matches('}')) {
            rust_use_bindings(head, &item, push);
        }
        return;
    }
    let (path, alias) = tree.split_once(" as ").map_or((tree, None), |(p, a)| (p, Some(a)));
    let full = join(path);
    if let Some((module, name)) = full.rsplit_once("::") {
        if name == "self" {
            let local = module.rsplit("::").next().unwrap_or(module);
            push(alias.unwrap_or(local), module, None);
        } else if name != "*" {
            push(alias.unwrap_or(name), module, Some(name));
        }
    }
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
    if is_sql_statement(trimmed) || RE_SQL_SUBQUERY.is_match(trimmed) {
        scan_sql_text(
            trimmed,
            seq_order,
            line_no.saturating_sub(1),
            enclosing.as_deref(),
            facts,
        );
    }
}

/// SQL statements in triple-quoted and backtick strings that span lines, with the line each starts
/// on. The line scan above reads the strings that fit on one line.
fn multiline_sql_strings(source: &str) -> Vec<(u32, &str)> {
    let mut out = Vec::new();
    let mut from = 0usize;
    while let Some(caps) = RE_SQL_STRING_OPEN.captures_at(source, from) {
        let (quote, verb) = (&caps[1], caps.get(2).expect("the verb always matches").start());
        let end = source[verb..].find(quote).map_or(source.len(), |len| verb + len);
        let text = &source[verb..end];
        if text.contains('\n') && is_sql_statement(text) {
            let line = source[..verb].matches('\n').count() + 1;
            out.push((u32::try_from(line).unwrap_or(u32::MAX), text));
            from = end;
        } else {
            from = verb;
        }
    }
    out
}

/// True when the text starts with a complete SQL statement head: a verb, its keyword and a table
/// name. Prose and code fragments that only contain the words do not count.
fn is_sql_statement(text: &str) -> bool {
    let Some(head) = RE_SQL_STATEMENT.captures(text) else {
        return false;
    };
    // `select the file from disk` has the words; a column list is names between commas.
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
    let ctes = cte_names(sql);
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

/// False when `FROM`, `JOIN` or `UPDATE` is no table access: `ON DUPLICATE KEY UPDATE col`,
/// `FOR UPDATE`, `IS DISTINCT FROM`, `EXTRACT(EPOCH FROM col)` and `FROM unnest(...)`.
fn reads_a_table(before: &str, matched: &str, after: &str) -> bool {
    let verb = matched.split_whitespace().next().unwrap_or("").to_ascii_uppercase();
    let previous = before.split_whitespace().next_back().unwrap_or("").to_ascii_uppercase();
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
                    ["EXTRACT", "SUBSTRING", "TRIM", "OVERLAY"].iter().any(|f| c.ends_with(f))
                })
        }
        _ => true,
    }
}

/// Names that a `WITH` clause defines, with the lines of their statement. A name that its own
/// non-recursive body reads (`WITH days AS (SELECT * FROM days)`) is a real table and is left out.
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
    source: &str,
    line: &str,
    next_line: &str,
    line_no: u32,
    enclosing: &Option<String>,
    facts: &mut FileFacts,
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
        let lower_callee = callee.to_ascii_lowercase();
        let is_topic_call = matches!(
            lower_callee.as_str(),
            "publish" | "subscribe" | "produce" | "consume" | "enqueue" | "send_to_queue"
        );
        let is_event_call = matches!(lower_callee.as_str(), "emit" | "broadcast");
        // `publish(` with its arguments on the next line.
        let arg_slice = if arg_slice.is_empty() && is_topic_call && line.trim_end().ends_with('(') {
            next_line.trim().trim_end_matches(')')
        } else {
            arg_slice
        };
        let (mut args, mut literal_args) = split_args_with_literals(arg_slice);
        if is_topic_call || is_event_call {
            for (i, arg) in args.iter_mut().enumerate().take(2) {
                if literal_args & (1 << i) == 0
                    && let Some(value) = crate::ts_query::string_constant(source, arg)
                {
                    *arg = value;
                    literal_args |= 1 << i;
                }
            }
        }

        // `fetch(url, opts)`: the matcher reads the method from the text of the options.
        if callee == "fetch"
            && literal_args & 2 == 0
            && let Some(object) = args.get(1).and_then(|name| object_constant(source, name))
        {
            args[1] = object;
        }

        // Emit topic / WebSocket high-signal literals on matching calls. A name that is not a
        // string (`ctx`, `topic`) says nothing about the channel.
        // Go passes a `context.Context` first; any other first argument is itself the channel.
        let name_at = usize::from(args.first().is_some_and(|a| {
            let a = a.trim();
            literal_args & 1 == 0
                && (a.starts_with("context.")
                    || a.ends_with(".Context()")
                    || a.to_ascii_lowercase().ends_with("ctx"))
        }));
        let named = args.get(name_at).filter(|_| literal_args & (1 << name_at) != 0);
        if let Some(first_arg) = named {
            if is_topic_call && !first_arg.is_empty() {
                push_unique_literal(
                    &mut facts.literals,
                    seen_literals,
                    LiteralKind::TopicName,
                    first_arg.clone(),
                    enclosing.clone(),
                    line_no,
                );
            } else if is_event_call && !first_arg.is_empty() {
                push_unique_literal(
                    &mut facts.literals,
                    seen_literals,
                    LiteralKind::WebSocketEvent,
                    first_arg.clone(),
                    enclosing.clone(),
                    line_no,
                );
            }
        }

        let call = CallFact {
            receiver,
            callee,
            args,
            enclosing_symbol: enclosing.clone(),
            assigned_to: if first_call { assigned_to.clone() } else { None },
            line: line_no,
        };
        facts.push_call(call, literal_args);
        first_call = false;
    }
}

/// Text of the object literal in `const name = { ... }`, when that is the only binding of `name` in
/// the file and every other use passes it as the last argument of a call. Any other use may
/// change the object or be another variable of that name.
fn object_constant(source: &str, name: &str) -> Option<String> {
    let is_ident = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    if name.is_empty() || !name.chars().all(is_ident) {
        return None;
    }
    let mut object = None;
    for (at, _) in source.match_indices(name) {
        let (before, after) = (&source[..at], &source[at + name.len()..]);
        if before.ends_with(is_ident) || after.starts_with(is_ident) {
            continue;
        }
        let after = after.trim_start();
        if let Some(rest) = after.strip_prefix(')') {
            // `(opts) {`, `(opts) =>` and `(opts): T` declare a parameter.
            if rest.trim_start().starts_with(['{', ':', '=']) {
                return None;
            }
            continue;
        }
        let declared = ["const", "let", "var"].iter().any(|k| {
            before
                .trim_end()
                .strip_suffix(k)
                .is_some_and(|b| !b.ends_with(is_ident) && before.ends_with(char::is_whitespace))
        });
        let (ty, value) = after.split_once('=')?;
        if !declared || object.is_some() || !(ty.is_empty() || ty.starts_with(':')) || ty.contains(['\n', ';']) {
            return None;
        }
        object = Some(balanced_object(value.trim_start())?.to_owned());
    }
    object
}

/// The `{ ... }` that `text` starts with, when nothing but a type follows it in the statement.
fn balanced_object(text: &str) -> Option<&str> {
    let (mut depth, mut quote, mut escaped) = (0usize, None, false);
    for (i, c) in text.char_indices() {
        match (quote, c) {
            _ if escaped => escaped = false,
            (Some(_), '\\') => escaped = true,
            (Some(q), _) if q == c => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'' | '`') => quote = Some(c),
            (None, '{') => depth += 1,
            (None, '}') => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    let (object, rest) = text.split_at(i + 1);
                    let rest = rest.trim_start_matches([' ', '\t']);
                    let ends = rest.is_empty()
                        || rest.starts_with([';', '\n', '\r'])
                        || rest.starts_with("as ")
                        || rest.starts_with("satisfies ");
                    let has_comment = object.contains("//") || object.contains("/*");
                    return (ends && !has_comment).then_some(object);
                }
            }
            (None, _) if depth == 0 => return None,
            (None, _) => {}
        }
    }
    None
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
    split_args_with_literals(arg_str).0
}

/// Arguments without their quotes, and a bit per argument that was a quoted string.
fn split_args_with_literals(arg_str: &str) -> (Vec<String>, u32) {
    let trimmed = arg_str.trim();
    if trimmed.is_empty() {
        return (Vec::new(), 0);
    }
    let mut literal_args = 0u32;
    let mut out: Vec<String> = Vec::new();
    let mut push = |raw: &str| {
        let piece = strip_quotes(raw.trim());
        if !piece.is_empty() {
            if piece.len() < raw.trim().len() && out.len() < 32 {
                literal_args |= 1 << out.len();
            }
            out.push(piece.to_owned());
        }
    };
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
                push(&trimmed[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    push(&trimmed[start..]);
    (out, literal_args)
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
    // Look for a declaration starting on or within 12 lines after the attribute.
    let target = nodes
        .iter()
        .filter(|n| {
            !matches!(
                n.kind,
                NodeKind::File | NodeKind::Import | NodeKind::Export | NodeKind::Parameter
            ) && n.span.start_line >= attr_line
                && n.span.start_line <= attr_line.saturating_add(12)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn tables(sql: &str) -> Vec<String> {
        let mut facts = FileFacts::new(FileId::INVALID, "a.sql", "sql");
        scan_sql_text(sql, None, 0, None, &mut facts);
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
            ("INSERT INTO hits (k) VALUES (1) ON DUPLICATE KEY UPDATE n = n + 1", vec!["hits"]),
            ("INSERT INTO hits (k) VALUES (1) ON CONFLICT (k) DO UPDATE SET n = 1 RETURNING k", vec!["hits"]),
            ("SELECT id FROM jobs FOR UPDATE SKIP LOCKED", vec!["jobs"]),
            ("SELECT EXTRACT(EPOCH FROM created_at) FROM events", vec!["events"]),
            ("SELECT id FROM events WHERE a IS DISTINCT FROM b", vec!["events"]),
            ("SELECT * FROM generate_series(1, 3) JOIN days ON true", vec!["days"]),
            ("DELETE FROM jobs WHERE id IN (SELECT id FROM gone)", vec!["jobs", "gone"]),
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
        // The body reads the real table of the same name.
        assert_eq!(tables("WITH days AS (SELECT * FROM days WHERE ok) SELECT 1"), ["days"]);
        // The next statement does not see the CTE.
        assert_eq!(
            tables("WITH gone AS (SELECT 1) SELECT * FROM gone;\nSELECT * FROM gone"),
            ["gone"]
        );
    }

    #[test]
    fn multiline_strings_hold_sql_only_when_they_start_a_statement() {
        let source = "def f(c):\n    \"\"\"Select the best\n    row from memory.\"\"\"\n    c.execute(\"\"\"\n        INSERT INTO orders (id)\n        VALUES (1)\n    \"\"\")\nconst q = `\n  UPDATE jobs\n  SET done = true\n`;\n";
        let found: Vec<(u32, &str)> = multiline_sql_strings(source)
            .into_iter()
            .map(|(line, sql)| (line, sql.split_whitespace().next().unwrap()))
            .collect();
        assert_eq!(found, [(5, "INSERT"), (9, "UPDATE")]);
    }
}
