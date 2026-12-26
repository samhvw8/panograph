//! Single-pass typed `FileFacts` IR and structural `EnvKeyOnly` secret sanitizer.
//!
//! `pano-extract` populates one [`FileFacts`] record per source or declarative file in a
//! single AST/document pass. `pano-contracts` evaluates declarative TOML packs and stateful
//! escape hatches exclusively against this typed IR — never re-parsing source text.
//!
//! # Security Invariant (`EnvKeyOnly`)
//!
//! Environment variable values (secrets, connection strings, tokens, passwords) MUST NEVER
//! be stored, serialized, logged, or echoed in error messages. [`EnvKeyOnly`] enforces this
//! structurally with a private key field and sanitizing constructors that strip or reject any
//! `=value` suffix before storage.

use std::collections::BTreeMap;
use std::fmt;

use pano_core::{ContractKind, FileId};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::primitives::ContractRole;

/// Role of an environment variable reference in source or `.env` files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvAccessRole {
    /// Environment variable is read by application code (e.g., `process.env.DATABASE_URL`, `std::env::var`).
    Read,
    /// Environment variable is declared/defined (e.g., `.env`, `.env.example`, `docker-compose.yml`).
    Define,
}

/// Errors produced when validating or sanitizing an environment variable key.
///
/// NOTE: Error variants intentionally NEVER echo raw input strings so secrets cannot leak
/// into logs or diagnostic output.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EnvSanitizeError {
    #[error("empty environment key or comment line")]
    EmptyOrComment,

    #[error("environment key contains an assignment value (`=`) where only a key name is allowed")]
    ContainsAssignmentValue,

    #[error("invalid environment variable key syntax (expected `[A-Za-z_][A-Za-z0-9_]*`)")]
    InvalidKeySyntax,
}

/// Structurally sanitized environment variable reference.
///
/// Stores ONLY the validated key name (`[A-Za-z_][A-Za-z0-9_]*`), its access role,
/// file identifier, and 1-based line number. Values are NEVER stored.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct EnvKeyOnly {
    key: String,
    role: EnvAccessRole,
    file_id: FileId,
    line: u32,
}

impl EnvKeyOnly {
    /// Sanitize an assignment line (such as `export DATABASE_URL=postgres://secret@host/db`
    /// or `API_KEY="sk-live-..."`) or bare key name, discarding everything from the first `=`
    /// onward and keeping ONLY the validated key name.
    pub fn sanitize(
        raw: &str,
        role: EnvAccessRole,
        file_id: FileId,
        line: u32,
    ) -> Result<Self, EnvSanitizeError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Err(EnvSanitizeError::EmptyOrComment);
        }

        // Strip optional shell `export ` prefix.
        let without_export = trimmed
            .strip_prefix("export ")
            .or_else(|| trimmed.strip_prefix("export\t"))
            .unwrap_or(trimmed)
            .trim_start();

        // Discard everything from `=` onward — secret values are never retained.
        let key_part = match without_export.split_once('=') {
            Some((lhs, _discarded_value)) => lhs.trim(),
            None => without_export.trim(),
        };

        // Strip surrounding quotes if a caller passed a quoted literal key like `"DATABASE_URL"`.
        let unquoted = strip_matching_quotes(key_part);
        validate_env_key_ident(unquoted)?;

        Ok(Self {
            key: unquoted.to_owned(),
            role,
            file_id,
            line,
        })
    }

    /// Strict constructor that REJECTS any input containing `=` instead of stripping it.
    ///
    /// Use this when extracting from code call sites (`std::env::var(arg)`) where an `=`
    /// indicates a mis-parsed assignment or secret literal rather than a bare key identifier.
    pub fn strict_key(
        raw_key: &str,
        role: EnvAccessRole,
        file_id: FileId,
        line: u32,
    ) -> Result<Self, EnvSanitizeError> {
        let trimmed = strip_matching_quotes(raw_key.trim());
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Err(EnvSanitizeError::EmptyOrComment);
        }
        if trimmed.contains('=') {
            return Err(EnvSanitizeError::ContainsAssignmentValue);
        }
        validate_env_key_ident(trimmed)?;

        Ok(Self {
            key: trimmed.to_owned(),
            role,
            file_id,
            line,
        })
    }

    /// Validated environment variable name (guaranteed `[A-Za-z_][A-Za-z0-9_]*`, never a value).
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Whether this occurrence reads or defines the variable.
    #[must_use]
    pub const fn role(&self) -> EnvAccessRole {
        self.role
    }

    /// Source file identifier.
    #[must_use]
    pub const fn file_id(&self) -> FileId {
        self.file_id
    }

    /// 1-based line number in the file.
    #[must_use]
    pub const fn line(&self) -> u32 {
        self.line
    }
}

impl fmt::Debug for EnvKeyOnly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvKeyOnly")
            .field("key", &self.key)
            .field("role", &self.role)
            .field("file_id", &self.file_id)
            .field("line", &self.line)
            .finish()
    }
}

impl fmt::Display for EnvKeyOnly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.key)
    }
}

/// Strip one layer of matching single, double, or backtick quotes.
#[must_use]
pub(crate) fn strip_matching_quotes(s: &str) -> &str {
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

/// Validate POSIX/dotenv environment variable key syntax (`[A-Za-z_][A-Za-z0-9_]*`).
pub(crate) fn validate_env_key_ident(s: &str) -> Result<(), EnvSanitizeError> {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return Err(EnvSanitizeError::EmptyOrComment);
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err(EnvSanitizeError::InvalidKeySyntax);
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(EnvSanitizeError::InvalidKeySyntax);
    }
    Ok(())
}

/// Import or module-binding fact captured in a single AST pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportFact {
    /// Raw module specifier (e.g. `"express"`, `"./routes/users"`, `"fastapi"`).
    pub module_path: String,
    /// Imported symbol names (e.g. `["Router"]`, `["FastAPI", "Depends"]`).
    #[serde(default)]
    pub imported_names: Vec<String>,
    /// Local alias or default import binding name (e.g. `"usersRouter"`, `"app"`).
    #[serde(default)]
    pub alias: Option<String>,
    /// True if this is a default or whole-module import (`import usersRouter from './users'`).
    #[serde(default)]
    pub is_default: bool,
    /// 1-based line number.
    pub line: u32,
}

/// Attribute, decorator, or annotation fact (e.g. `@app.get("/users")`, `#[get("/")]`, `@GetMapping`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttrFact {
    /// Attribute or decorator name (e.g. `"app.get"`, `"get"`, `"GetMapping"`, `"Service"`).
    pub name: String,
    /// Positional literal or identifier arguments in declaration order.
    #[serde(default)]
    pub args: Vec<String>,
    /// Named/keyword arguments (e.g. `[("path", "/users"), ("method", "GET")]`).
    #[serde(default)]
    pub named_args: Vec<(String, String)>,
    /// Symbol directly decorated by this attribute (function, method, class, struct, field).
    #[serde(default)]
    pub target_symbol: Option<String>,
    /// Enclosing class/struct/controller symbol if this attribute decorates a member.
    #[serde(default)]
    pub enclosing_symbol: Option<String>,
    /// 1-based line number.
    pub line: u32,
}

impl AttrFact {
    /// Fetch a named argument by key (case-insensitive) or fall back to positional `index`.
    #[must_use]
    pub fn arg_named_or_pos(&self, named: Option<&str>, index: usize) -> Option<&str> {
        if let Some(key) = named {
            if let Some((_, val)) = self
                .named_args
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
            {
                return Some(val.as_str());
            }
        }
        self.args.get(index).map(String::as_str)
    }
}

/// Function, method, or builder call-site fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallFact {
    /// Receiver expression or module qualifier (e.g. `Some("app")`, `Some("router")`, `Some("Route")`).
    #[serde(default)]
    pub receiver: Option<String>,
    /// Callee method or function name (e.g. `"get"`, `"POST"`, `"use"`, `"fetch"`, `"AddScoped"`).
    pub callee: String,
    /// Ordered arguments (string literals stripped or preserved, identifiers, etc.).
    #[serde(default)]
    pub args: Vec<String>,
    /// Enclosing function, method, or class symbol name.
    #[serde(default)]
    pub enclosing_symbol: Option<String>,
    /// Variable/constant binding receiving the call result, if any (e.g. `const r = express.Router()`).
    #[serde(default)]
    pub assigned_to: Option<String>,
    /// 1-based line number.
    pub line: u32,
}

/// JSX, TSX, Svelte, Vue, or Liquid template tag fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsxOrTemplateTagFact {
    /// Element or template tag name (e.g. `"Link"`, `"Route"`, `"form"`, `"render"`, `"include"`).
    pub tag_name: String,
    /// Tag attributes as `(name, value)` pairs (e.g. `[("href", "/users/[id]")]`).
    #[serde(default)]
    pub attrs: Vec<(String, String)>,
    /// Enclosing component or function symbol name.
    #[serde(default)]
    pub enclosing_symbol: Option<String>,
    /// 1-based line number.
    pub line: u32,
}

impl JsxOrTemplateTagFact {
    /// Look up an attribute value by name (case-insensitive).
    #[must_use]
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Kind of structured schema or IDL fact extracted from SQL, ORM, `.proto`, GraphQL, or OpenAPI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaFactKind {
    SqlCreateTable,
    SqlAlterTable,
    SqlDropTable,
    OrmModel,
    ProtoService,
    ProtoRpc,
    GraphQlQuery,
    GraphQlMutation,
    GraphQlSubscription,
    OpenApiOperation,
}

/// Declarative schema or IDL fact (SQL DDL/migration, ORM model, gRPC `.proto`, GraphQL, OpenAPI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaFact {
    /// Specific schema/IDL construct kind.
    pub kind: SchemaFactKind,
    /// Primary identifier (table name, RPC method name, GraphQL field, route path).
    pub name: String,
    /// Optional parent scope (proto service name, ORM model class, HTTP method).
    #[serde(default)]
    pub parent: Option<String>,
    /// Optional structural detail (e.g., `"ADD COLUMN email TEXT"`, column list).
    #[serde(default)]
    pub detail: Option<String>,
    /// Optional explicit sequence number for ordered migrations.
    #[serde(default)]
    pub seq_order: Option<u32>,
    /// 1-based line number.
    pub line: u32,
}

/// Classification of high-signal string literals captured during single-pass extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiteralKind {
    HttpUrl,
    RoutePath,
    TopicName,
    TableName,
    EnvKey(EnvAccessRole),
    GrpcMethod,
    GraphQlField,
    WebSocketEvent,
    ExportedHttpMethod,
    Generic,
}

/// High-signal string or configuration literal fact.
///
/// For `LiteralKind::EnvKey(_)`, use [`LiteralFact::env_key`] (which enforces [`EnvKeyOnly`])
/// so secret values can never enter the IR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiteralFact {
    pub kind: LiteralKind,
    pub value: String,
    #[serde(default)]
    pub enclosing_symbol: Option<String>,
    pub line: u32,
}

impl LiteralFact {
    /// Construct an environment-key [`LiteralFact`] from a structurally sanitized [`EnvKeyOnly`].
    #[must_use]
    pub fn from_env_key(env_key: &EnvKeyOnly, enclosing_symbol: Option<String>) -> Self {
        Self {
            kind: LiteralKind::EnvKey(env_key.role()),
            value: env_key.key().to_owned(),
            enclosing_symbol,
            line: env_key.line(),
        }
    }

    /// Sanitize raw `.env` or code text into an env-key [`LiteralFact`], stripping any secret value.
    pub fn env_key_sanitized(
        raw: &str,
        role: EnvAccessRole,
        file_id: FileId,
        line: u32,
        enclosing_symbol: Option<String>,
    ) -> Result<Self, EnvSanitizeError> {
        let sanitized = EnvKeyOnly::sanitize(raw, role, file_id, line)?;
        Ok(Self::from_env_key(&sanitized, enclosing_symbol))
    }
}

/// Single-pass extracted facts for one repository file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileFacts {
    /// Dense file identifier from `pano-core`.
    pub file_id: FileId,
    /// Repository-relative POSIX path (e.g. `"src/routes/users.ts"`).
    pub rel_path: String,
    /// Canonical lowercase language identifier (e.g. `"typescript"`, `"python"`, `"rust"`, `"sql"`).
    pub language: String,
    #[serde(default)]
    pub imports: Vec<ImportFact>,
    #[serde(default)]
    pub attrs: Vec<AttrFact>,
    #[serde(default)]
    pub calls: Vec<CallFact>,
    #[serde(default)]
    pub tags: Vec<JsxOrTemplateTagFact>,
    #[serde(default)]
    pub schemas: Vec<SchemaFact>,
    #[serde(default)]
    pub literals: Vec<LiteralFact>,
    /// Bit `i` of entry `n` is set when argument `i` of `calls[n]` is a string literal or a
    /// same-file string constant. Empty when the producer of the facts did not record it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub call_literal_args: Vec<u32>,
    /// Local name -> module and exported name, one row per imported binding.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub import_bindings: Vec<ImportBinding>,
    /// Routes found by `ts_query` rules and by the line-based route files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<ExtractedRoute>,
    /// HTTP client calls found by `ts_query` rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_calls: Vec<HttpClientCall>,
    /// Router mounts and router prefixes found by `ts_query` rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<RouterMount>,
    /// Topic, dependency-injection, RPC and table keys found by `ts_query` rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub topic_events: Vec<TopicEvent>,
    /// Edges the syntax implies but no call expression states (JSX render, template handlers).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub call_hints: Vec<SynthesizedCallHint>,
    /// Uses of module-level variables that no local declaration hides (Python, TS/JS, Go).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub value_reads: Vec<ValueRead>,
    /// Top-level constants that hold one URL path (`API_PREFIX = "/api"`), so that a router mount
    /// in another file can name its prefix. No other string is kept here.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub string_constants: BTreeMap<String, String>,
    /// Resolved static URL base definitions for HTTP client composition (`const V1 = `${ROOT}/v1``,
    /// `URLS.base`, `process.env.X || '/api/v1'`, `export default '/api/v1'`, and `http(s)://host/path`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub url_defs: BTreeMap<String, String>,
    /// Name of the JS/TS/CommonJS default-exported symbol (`export default fn/class/ident`,
    /// `export { ident as default }`, `module.exports = ident`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_export: Option<String>,
    /// Explicit JS/TS module re-exports (`export * from './x'`, `export * as ns from './x'`,
    /// `export { a as b, default as c } from './x'`, and local `export { a as b }`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reexports: Vec<ReexportFact>,
    /// Static Python `__all__ = [...]` / `(...)` export list, when explicitly declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub py_all: Option<Vec<String>>,
    /// `(line, col, name)` tuples where a bare identifier is lexically shadowed by an enclosing
    /// local parameter, variable, `catch` binding, or local function declaration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shadowed_names: Vec<(u32, u16, String)>,
}

/// One explicit JS/TS re-export (`export ... from './mod'` or local `export { a as b }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReexportFact {
    /// Source module specifier for `export ... from './t'`, or `None` for local `export { a as b }`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// Original symbol name in source module/file (`"*"`, `"default"`, or identifier).
    pub imported: String,
    /// Exported name exposed by this file (`"*"`, `"default"`, namespace alias, or identifier).
    pub exported: String,
    pub line: u32,
}

/// One use of a variable that the function around it does not declare.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValueRead {
    /// Extraction key of the function, or of the file for module-level code.
    pub from_key: String,
    pub name: String,
    /// Imported module in front of the name (`cfg` in `cfg.LIMIT`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receiver: Option<String>,
    pub line: u32,
    pub col: u16,
}

/// One imported binding with its alias resolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportBinding {
    /// Name used in this file.
    pub local: String,
    /// Module path as written.
    pub module: String,
    /// Name in the module; `None` for a default, namespace or whole-module import.
    pub exported: Option<String>,
    /// Optional 1-based inclusive `(start_line, end_line)` lexical scope for callback-local
    /// bindings (e.g. `import('./m').then(m => m.run())`); `None` means file-wide.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_lines: Option<(u32, u32)>,
    /// Optional 1-based inclusive `(start_line, start_col, end_line, end_col)` lexical scope
    /// derived from exact Tree-sitter CST `start_byte..end_byte` ranges so same-line sibling
    /// blocks (`{ const m = await import('./a'); m.f(); } m.f();`) stay strictly isolated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_span: Option<(u32, u16, u32, u16)>,
}

/// A route declaration read from the syntax tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedRoute {
    pub pack_id: String,
    pub rule_id: String,
    /// Upper-case HTTP verb or `ANY`.
    pub method: String,
    /// Path with every lexical scope prefix applied.
    pub path: String,
    pub handler: Option<String>,
    /// Router variable the route is registered on.
    pub owner: Option<String>,
    /// Function that encloses the registration.
    pub owner_scope: Option<String>,
    pub role: ContractRole,
    pub line: u32,
}

/// An HTTP client call read from the syntax tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpClientCall {
    pub pack_id: String,
    pub rule_id: String,
    /// Upper-case HTTP verb; `ANY` when the options argument is dynamic.
    pub method: String,
    pub url: String,
    /// Imported or cross-file constant that precedes `url` (`BASE` in `` `${BASE}/items/${id}` ``
    /// or `USERS` in `fetch(USERS)`). Resolved by `RouterMountPack`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_symbol: Option<String>,
    /// Client variable the call is made on (`api` in `api.get(...)`).
    pub receiver: Option<String>,
    /// False when `receiver` is an import that counts as a client only if the module it comes
    /// from declares one (`axios.create`).
    pub confirmed: bool,
    pub enclosing_symbol: Option<String>,
    pub line: u32,
}

/// A router prefix or a mount of one router on another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterMount {
    pub pack_id: String,
    pub rule_id: String,
    /// Router that receives the mount; `None` when `prefix` belongs to `target` itself.
    pub owner: Option<String>,
    pub owner_scope: Option<String>,
    /// Mounted router variable, function or module.
    pub target: String,
    /// True when `target` is a module path (`include('app.urls')`, `require('./users')`).
    pub target_is_module: bool,
    pub prefix: String,
    /// Constant that continues `prefix` and that the file itself does not define (`API_PREFIX`,
    /// `config.API_PREFIX`). When no imported file defines it either, the mount is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_symbol: Option<String>,
    /// Fixed HTTP verb declared inside a wrapper (`fetch(url, { method: 'POST' })`,
    /// `axios.post(url)`), inherited by cross-file wrapper calls that omit an explicit verb.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_method: Option<String>,
    pub line: u32,
}

/// A keyed contract endpoint read from the syntax tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopicEvent {
    pub pack_id: String,
    pub rule_id: String,
    pub contract_kind: ContractKind,
    /// Full contract key (`topic::orders.created`, `di::component:app-card`).
    pub key: String,
    pub role: ContractRole,
    pub symbol: Option<String>,
    pub line: u32,
}

/// An edge implied by syntax that is not a call expression.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SynthesizedCallHint {
    pub pack_id: String,
    pub rule_id: String,
    pub from: Option<String>,
    pub to: String,
    pub label: String,
    pub line: u32,
}

impl Default for FileFacts {
    fn default() -> Self {
        Self {
            file_id: FileId::INVALID,
            rel_path: String::new(),
            language: String::new(),
            imports: Vec::new(),
            attrs: Vec::new(),
            calls: Vec::new(),
            tags: Vec::new(),
            schemas: Vec::new(),
            literals: Vec::new(),
            call_literal_args: Vec::new(),
            import_bindings: Vec::new(),
            routes: Vec::new(),
            client_calls: Vec::new(),
            mounts: Vec::new(),
            topic_events: Vec::new(),
            call_hints: Vec::new(),
            value_reads: Vec::new(),
            string_constants: BTreeMap::new(),
            url_defs: BTreeMap::new(),
            default_export: None,
            reexports: Vec::new(),
            py_all: None,
            shadowed_names: Vec::new(),
        }
    }
}

impl FileFacts {
    /// Create an empty [`FileFacts`] container for a file.
    #[must_use]
    pub fn new(file_id: FileId, rel_path: impl Into<String>, language: impl Into<String>) -> Self {
        Self {
            file_id,
            rel_path: rel_path.into(),
            language: language.into(),
            ..Self::default()
        }
    }

    /// True when nothing was extracted, as for a file that is known by its path only.
    #[must_use]
    pub fn is_bare(&self) -> bool {
        self.imports.is_empty()
            && self.attrs.is_empty()
            && self.calls.is_empty()
            && self.tags.is_empty()
            && self.schemas.is_empty()
            && self.literals.is_empty()
            && self.import_bindings.is_empty()
            && self.routes.is_empty()
            && self.client_calls.is_empty()
            && self.mounts.is_empty()
            && self.topic_events.is_empty()
            && self.string_constants.is_empty()
            && self.reexports.is_empty()
    }

    /// Append a call and the literal-argument mask that belongs to it.
    pub fn push_call(&mut self, call: CallFact, literal_args: u32) {
        self.call_literal_args.resize(self.calls.len(), 0);
        self.calls.push(call);
        self.call_literal_args.push(literal_args);
    }

    /// Whether argument `arg` of `calls[call]` is a string literal. `None` when unknown.
    #[must_use]
    pub fn call_arg_is_literal(&self, call: usize, arg: usize) -> Option<bool> {
        if self.call_literal_args.len() != self.calls.len() {
            return None;
        }
        self.call_literal_args
            .get(call)
            .map(|mask| arg < 32 && mask & (1 << arg) != 0)
    }

    /// Sanitize and append an environment variable key fact, guaranteeing no secret value is stored.
    pub fn push_env_key(
        &mut self,
        raw: &str,
        role: EnvAccessRole,
        line: u32,
        enclosing_symbol: Option<String>,
    ) -> Result<EnvKeyOnly, EnvSanitizeError> {
        let sanitized = EnvKeyOnly::sanitize(raw, role, self.file_id, line)?;
        self.literals
            .push(LiteralFact::from_env_key(&sanitized, enclosing_symbol));
        Ok(sanitized)
    }

    /// Parse all lines of a `.env` file into sanitized [`EnvKeyOnly`] facts, skipping comments and
    /// blank lines and stripping every `=value` secret payload.
    pub fn ingest_dotenv_lines(&mut self, content: &str) -> Vec<EnvKeyOnly> {
        let mut out = Vec::new();
        for (idx, line_str) in content.lines().enumerate() {
            let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            if let Ok(key) = self.push_env_key(line_str, EnvAccessRole::Define, line_no, None) {
                out.push(key);
            }
        }
        out
    }
}
