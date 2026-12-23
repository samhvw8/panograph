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

use std::fmt;

use pano_core::FileId;
use serde::{Deserialize, Serialize};
use thiserror::Error;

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
