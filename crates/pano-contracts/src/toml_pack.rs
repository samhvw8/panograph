//! Declarative `.panograph/frameworks/*.toml` pack loader, `schema_version = 1` validation,
//! `DependencySet` gating (`O(active_packs)` evaluation), and built-in default packs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use pano_core::config::{ConfigError, validate_toml_schema_version};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::facts::EnvSanitizeError;
use crate::primitives::{RulePrimitive, TS_QUERY_CAPTURES, TsQueryEmitKind};

/// Errors produced while loading, validating, or evaluating framework packs.
#[derive(Debug, Error)]
pub enum ContractError {
    #[error("framework pack schema_version error{}: {source}", fmt_opt_path(.path))]
    InvalidSchemaVersion {
        path: Option<PathBuf>,
        #[source]
        source: ConfigError,
    },

    #[error("failed to parse framework pack TOML{}: {message}", fmt_opt_path(.path))]
    TomlParse {
        path: Option<PathBuf>,
        message: String,
    },

    #[error("failed to read framework pack '{}': {source}", .path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid framework pack '{pack_id}': {reason}")]
    InvalidPack { pack_id: String, reason: String },

    #[error(transparent)]
    EnvSanitize(#[from] EnvSanitizeError),
}

fn fmt_opt_path(path: &Option<PathBuf>) -> String {
    match path {
        Some(p) => format!(" in '{}'", p.display()),
        None => String::new(),
    }
}

/// One declarative rule entry inside a [`FrameworkPack`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackRule {
    /// Rule identifier unique within the pack.
    pub id: String,
    /// Optional human-readable description.
    #[serde(default)]
    pub description: Option<String>,
    /// Optional per-rule language filter overriding or narrowing the pack's `languages`.
    #[serde(default)]
    pub languages: Vec<String>,
    /// Declarative rule primitive payload (`primitive = "..."`).
    #[serde(flatten)]
    pub primitive: RulePrimitive,
}

/// Declarative framework pack parsed from `.panograph/frameworks/*.toml` or built-in defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameworkPack {
    /// Required top-level schema version (must equal `1`).
    pub schema_version: u32,
    /// Unique lowercase pack identifier (e.g. `"express"`, `"fastapi"`, `"my-internal-rpc"`).
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Target languages (empty means any language).
    #[serde(default)]
    pub languages: Vec<String>,
    /// Dependencies that activate this pack (empty means always active for matching files).
    #[serde(default)]
    pub detect_deps: Vec<String>,
    /// Ordered declarative rules evaluated when this pack is active.
    #[serde(default)]
    pub rules: Vec<PackRule>,
    /// True when loaded from a repo-local `.panograph/frameworks/*.toml` file rather than embedded defaults.
    #[serde(skip)]
    pub is_custom: bool,
}

impl FrameworkPack {
    /// True if this pack applies to a file's language (empty `languages` matches all).
    #[must_use]
    pub fn matches_language(&self, lang: &str) -> bool {
        self.languages.is_empty()
            || self
                .languages
                .iter()
                .any(|l| l.eq_ignore_ascii_case(lang))
    }
}

/// Set of declared repository/package dependencies and explicit pack overrides used for
/// `O(active_packs)` dependency gating.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DependencySet {
    deps: BTreeSet<String>,
    explicit_packs: BTreeSet<String>,
}

impl DependencySet {
    /// Create an empty dependency set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a [`DependencySet`] from an iterator of dependency names.
    pub fn from_deps<I, S>(iter: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut set = Self::new();
        for dep in iter {
            set.add_dep(dep);
        }
        set
    }

    /// Add a declared dependency name (stored lowercase).
    pub fn add_dep(&mut self, name: impl AsRef<str>) {
        let norm = name.as_ref().trim().to_ascii_lowercase();
        if !norm.is_empty() {
            self.deps.insert(norm);
        }
    }

    /// Explicitly force-enable a pack by its `id` regardless of `detect_deps`.
    pub fn enable_pack(&mut self, pack_id: impl AsRef<str>) {
        let norm = pack_id.as_ref().trim().to_ascii_lowercase();
        if !norm.is_empty() {
            self.explicit_packs.insert(norm);
        }
    }

    /// Check whether a dependency needle matches any declared dependency (case-insensitive).
    ///
    /// Supports exact matches and scoped/module prefix matches (e.g. `org.springframework.boot`
    /// matches `org.springframework.boot:spring-boot-starter-web`, and `github.com/gin-gonic/gin`
    /// matches `github.com/gin-gonic/gin`).
    #[must_use]
    pub fn contains(&self, needle: &str) -> bool {
        let target = needle.trim().to_ascii_lowercase();
        if target.is_empty() {
            return false;
        }
        if self.deps.contains(&target) {
            return true;
        }
        self.deps.iter().any(|declared| {
            declared
                .strip_prefix(&target)
                .is_some_and(|rest| rest.starts_with(':') || rest.starts_with('/'))
        })
    }

    /// True if the given pack should be activated for this dependency set.
    ///
    /// A pack activates ONLY when:
    /// 1. Its `id` is explicitly enabled via [`Self::enable_pack`], OR
    /// 2. Its `detect_deps` is empty (universal/language-only pack), OR
    /// 3. At least one dependency in `detect_deps` is present in this set.
    #[must_use]
    pub fn is_pack_active(&self, pack: &FrameworkPack) -> bool {
        if self
            .explicit_packs
            .contains(&pack.id.to_ascii_lowercase())
        {
            return true;
        }
        if pack.detect_deps.is_empty() {
            return true;
        }
        pack.detect_deps.iter().any(|dep| self.contains(dep))
    }

    /// True if an escape-hatch pack with `id` and `detect_deps` should activate.
    #[must_use]
    pub fn is_escape_active(&self, pack_id: &str, detect_deps: &[&str]) -> bool {
        if self
            .explicit_packs
            .contains(&pack_id.to_ascii_lowercase())
        {
            return true;
        }
        if detect_deps.is_empty() {
            return true;
        }
        detect_deps.iter().any(|dep| self.contains(dep))
    }

    /// Number of declared dependencies.
    #[must_use]
    pub fn len(&self) -> usize {
        self.deps.len()
    }

    /// True if no dependencies are declared.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.deps.is_empty()
    }
}

/// Parse and validate a [`FrameworkPack`] TOML document.
///
/// Enforces top-level `schema_version = 1` via [`pano_core::config::validate_toml_schema_version`],
/// rejects unknown top-level and rule keys, and validates `ts_query` captures and `inject_language`.
pub fn parse_framework_pack(
    raw_toml: &str,
    source_path: Option<&Path>,
) -> Result<FrameworkPack, ContractError> {
    validate_toml_schema_version(raw_toml).map_err(|source| ContractError::InvalidSchemaVersion {
        path: source_path.map(Path::to_path_buf),
        source,
    })?;

    let raw_value: toml::Value =
        toml::from_str(raw_toml).map_err(|err| ContractError::TomlParse {
            path: source_path.map(Path::to_path_buf),
            message: err.to_string(),
        })?;
    validate_unknown_pack_keys(&raw_value, source_path)?;

    let mut pack: FrameworkPack = toml::from_str(raw_toml).map_err(|err| ContractError::TomlParse {
        path: source_path.map(Path::to_path_buf),
        message: err.to_string(),
    })?;
    pack.is_custom = source_path.is_some();

    if pack.id.trim().is_empty() {
        return Err(ContractError::InvalidPack {
            pack_id: "<empty>".to_owned(),
            reason: "pack `id` must be non-empty".to_owned(),
        });
    }
    if pack.name.trim().is_empty() {
        return Err(ContractError::InvalidPack {
            pack_id: pack.id.clone(),
            reason: "pack `name` must be non-empty".to_owned(),
        });
    }
    for rule in &pack.rules {
        if rule.id.trim().is_empty() {
            return Err(ContractError::InvalidPack {
                pack_id: pack.id.clone(),
                reason: "every rule in `[[rules]]` must have a non-empty `id`".to_owned(),
            });
        }
        if let RulePrimitive::TsQuery {
            query,
            emit,
            capture_map,
            inject_language,
            ..
        } = &rule.primitive
        {
            validate_ts_query(
                &pack,
                rule,
                query,
                *emit,
                capture_map,
                inject_language.as_deref(),
            )?;
        }
    }

    Ok(pack)
}

const VALID_PACK_KEYS: &[&str] = &[
    "schema_version",
    "id",
    "name",
    "languages",
    "detect_deps",
    "rules",
];

const VALID_RULE_COMMON_KEYS: &[&str] = &["id", "description", "languages", "primitive"];

fn allowed_primitive_keys(primitive: &str) -> Option<&'static [&'static str]> {
    match primitive {
        "attribute_route" => Some(&[
            "attributes",
            "method_map",
            "default_method",
            "class_prefix_attrs",
            "path_arg_index",
            "path_named_arg",
            "role",
        ]),
        "builder_call_route" => Some(&[
            "receivers",
            "methods",
            "case_insensitive_method",
            "path_arg_index",
            "handler_arg_index",
            "http_method_override",
            "tag_patterns",
            "role",
        ]),
        "filesystem_convention_router" => Some(&[
            "root_dirs",
            "file_names",
            "strip_route_groups",
            "url_prefix",
            "export_http_methods",
            "default_method",
            "role",
        ]),
        "di_binding" => Some(&[
            "provide_attrs",
            "consume_attrs",
            "provide_calls",
            "consume_calls",
            "key_arg_index",
        ]),
        "orm_and_sql_table" => Some(&[
            "schema_kinds",
            "model_attrs",
            "define_calls",
            "query_calls",
            "table_arg_index",
            "emit_migrations",
            "role",
        ]),
        "async_topic_and_rpc" => Some(&[
            "channel",
            "produce_calls",
            "consume_calls",
            "receivers",
            "key_arg_index",
            "schema_kinds",
            "match_literals",
        ]),
        "ts_query" => Some(&[
            "query",
            "emit",
            "contract_kind",
            "role",
            "default_method",
            "key_prefix",
            "label",
            "capture_map",
            "requires",
            "paths",
            "inject_language",
        ]),
        _ => None,
    }
}

fn validate_unknown_pack_keys(
    raw_value: &toml::Value,
    source_path: Option<&Path>,
) -> Result<(), ContractError> {
    let Some(table) = raw_value.as_table() else {
        return Ok(());
    };
    let pack_id = table
        .get("id")
        .and_then(toml::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            source_path
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .unwrap_or("<pack>")
                .to_owned()
        });
    for key in table.keys() {
        if !VALID_PACK_KEYS.contains(&key.as_str()) {
            return Err(ContractError::InvalidPack {
                pack_id,
                reason: format!(
                    "unknown top-level key `{key}` (valid keys: {})",
                    VALID_PACK_KEYS.join(", ")
                ),
            });
        }
    }
    if let Some(rules) = table.get("rules").and_then(toml::Value::as_array) {
        for (idx, item) in rules.iter().enumerate() {
            let Some(rt) = item.as_table() else {
                continue;
            };
            let rule_id = rt
                .get("id")
                .and_then(toml::Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("#{idx}"));
            let Some(prim) = rt.get("primitive").and_then(toml::Value::as_str) else {
                continue;
            };
            let Some(prim_keys) = allowed_primitive_keys(prim) else {
                continue;
            };
            for key in rt.keys() {
                let k = key.as_str();
                if !VALID_RULE_COMMON_KEYS.contains(&k) && !prim_keys.contains(&k) {
                    let mut valid: Vec<&str> = VALID_RULE_COMMON_KEYS.to_vec();
                    valid.extend_from_slice(prim_keys);
                    return Err(ContractError::InvalidPack {
                        pack_id,
                        reason: format!(
                            "rule `{rule_id}` ({prim}): unknown key `{key}` (valid keys: {})",
                            valid.join(", ")
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Languages accepted by `inject_language` on `ts_query` rules (`emit = "inject"`).
#[must_use]
pub fn is_supported_inject_language(lang: &str) -> bool {
    matches!(
        lang.trim().to_ascii_lowercase().as_str(),
        "sql"
            | "postgres"
            | "postgresql"
            | "mysql"
            | "sqlite"
            | "graphql"
            | "gql"
            | "html"
            | "htm"
            | "yaml"
            | "yml"
            | "javascript"
            | "js"
            | "typescript"
            | "ts"
            | "tsx"
            | "jsx"
            | "arkts"
            | "python"
            | "py"
            | "rust"
            | "rs"
            | "go"
            | "java"
            | "kotlin"
            | "kt"
            | "csharp"
            | "cs"
            | "c_sharp"
            | "c"
            | "cpp"
            | "cc"
            | "cxx"
            | "objc"
            | "ruby"
            | "rb"
            | "php"
            | "swift"
            | "scala"
            | "dart"
            | "lua"
            | "luau"
            | "zig"
            | "elixir"
            | "erlang"
            | "haskell"
            | "ocaml"
            | "julia"
            | "r"
            | "perl"
            | "bash"
            | "sh"
            | "zsh"
            | "nix"
            | "solidity"
            | "terraform"
            | "hcl"
            | "tf"
            | "cobol"
            | "pascal"
            | "vbnet"
            | "tla"
            | "tlaplus"
            | "spock"
            | "lean"
            | "lean4"
            | "json"
            | "css"
            | "toml"
    )
}

/// Checks that need no grammar: languages to run on, a capture the emit kind can use, capture
/// names that exist, and valid `inject_language`. The query itself is compiled by `pano-extract`.
fn validate_ts_query(
    pack: &FrameworkPack,
    rule: &PackRule,
    query: &str,
    emit: TsQueryEmitKind,
    capture_map: &BTreeMap<String, String>,
    inject_language: Option<&str>,
) -> Result<(), ContractError> {
    let invalid = |reason: String| ContractError::InvalidPack {
        pack_id: pack.id.clone(),
        reason: format!("ts_query rule `{}`: {reason}", rule.id),
    };
    if pack.languages.is_empty() && rule.languages.is_empty() {
        return Err(invalid("needs `languages` on the rule or the pack".to_owned()));
    }
    if let Some(lang) = inject_language
        && !is_supported_inject_language(lang)
    {
        return Err(invalid(format!(
            "unsupported `inject_language` `{lang}` (supported include: sql, graphql, html, yaml, javascript, typescript, python, rust, go, java, terraform)"
        )));
    }
    if let Some(unknown) = capture_map
        .values()
        .find(|name| !TS_QUERY_CAPTURES.contains(&name.as_str()))
    {
        let allowed = emit.allowed_captures();
        return Err(invalid(format!(
            "`capture_map` names an unknown capture `{unknown}` (valid captures for emit = \"{}\": @{}; predicate-only captures start with '@_')",
            emit.as_str(),
            allowed.join(", @")
        )));
    }
    let required = emit.required_captures();
    let binds = |standard: &str| {
        query.contains(&format!("@{standard}"))
            || capture_map
                .iter()
                .any(|(from, to)| to == standard && query.contains(&format!("@{from}")))
    };
    if required.iter().any(|c| binds(c)) {
        Ok(())
    } else {
        let allowed = emit.allowed_captures();
        Err(invalid(format!(
            "the query binds none of @{} (valid captures for emit = \"{}\": @{})",
            required.join(", @"),
            emit.as_str(),
            allowed.join(", @")
        )))
    }
}

/// Registry holding built-in and user-defined `.panograph/frameworks/*.toml` packs.
#[derive(Debug, Clone, Default)]
pub struct PackRegistry {
    packs: BTreeMap<String, FrameworkPack>,
}

impl PackRegistry {
    /// Create an empty registry with no packs loaded.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Create a registry pre-populated with all embedded built-in framework packs.
    pub fn with_builtins() -> Result<Self, ContractError> {
        static BUILTINS: OnceLock<PackRegistry> = OnceLock::new();
        if let Some(cached) = BUILTINS.get() {
            return Ok(cached.clone());
        }
        let mut reg = Self::empty();
        for (_name, raw) in builtin_pack_tomls() {
            let pack = parse_framework_pack(raw, None)?;
            reg.register(pack);
        }
        let _ = BUILTINS.set(reg.clone());
        Ok(reg)
    }

    /// Register or replace a pack by its `id`.
    pub fn register(&mut self, pack: FrameworkPack) {
        self.packs.insert(pack.id.clone(), pack);
    }

    /// Load all custom `*.toml` packs from `<repo_root>/.panograph/frameworks/`.
    ///
    /// Returns the number of custom packs loaded. Missing directory returns `Ok(0)`.
    pub fn load_from_repo(&mut self, repo_root: &Path) -> Result<usize, ContractError> {
        let dir = repo_root.join(".panograph").join("frameworks");
        if !dir.is_dir() {
            return Ok(0);
        }

        let mut toml_paths = Vec::new();
        let entries = fs::read_dir(&dir).map_err(|source| ContractError::Io {
            path: dir.clone(),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| ContractError::Io {
                path: dir.clone(),
                source,
            })?;
            let path = entry.path();
            if path.is_file() && path.extension().is_some_and(|ext| ext == "toml") {
                toml_paths.push(path);
            }
        }
        toml_paths.sort();

        let mut loaded = 0;
        for path in toml_paths {
            let raw = fs::read_to_string(&path).map_err(|source| ContractError::Io {
                path: path.clone(),
                source,
            })?;
            let pack = parse_framework_pack(&raw, Some(&path))?;
            self.register(pack);
            loaded += 1;
        }
        Ok(loaded)
    }

    /// Look up a registered pack by `id`.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&FrameworkPack> {
        self.packs.get(id)
    }

    /// Return all registered packs in deterministic `id` order.
    #[must_use]
    pub fn all_packs(&self) -> Vec<&FrameworkPack> {
        self.packs.values().collect()
    }

    /// Return ONLY the packs active for `deps`, keeping per-file evaluation `O(active_packs)`.
    #[must_use]
    pub fn active_packs(&self, deps: &DependencySet) -> Vec<&FrameworkPack> {
        self.packs
            .values()
            .filter(|pack| deps.is_pack_active(pack))
            .collect()
    }

    /// Total number of registered packs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.packs.len()
    }

    /// True if no packs are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.packs.is_empty()
    }
}

/// Embedded built-in Express.js pack (`express`).
pub const BUILTIN_EXPRESS_TOML: &str = r#"
schema_version = 1
id = "express"
name = "Express.js HTTP Router"
languages = ["typescript", "javascript", "tsx", "jsx"]
detect_deps = ["express", "express-promise-router"]

[[rules]]
id = "express-builder-routes"
primitive = "builder_call_route"
receivers = ["app", "router", "usersRouter", "apiRouter", "authRouter"]
methods = ["get", "post", "put", "patch", "delete", "head", "options", "all"]
path_arg_index = 0
handler_arg_index = 1
role = "producer"

[[rules]]
id = "express-fetch-clients"
primitive = "builder_call_route"
receivers = [""]
methods = ["fetch"]
path_arg_index = 0
role = "consumer"

[[rules]]
id = "express-axios-clients"
primitive = "builder_call_route"
receivers = ["axios"]
methods = ["get", "post", "put", "patch", "delete"]
path_arg_index = 0
role = "consumer"

[[rules]]
id = "express-routes"
primitive = "ts_query"
emit = "route"
requires = ["express","Router"]
query = '''
(call_expression
  function: (member_expression object: (_) @route.owner property: (property_identifier) @route.method)
  arguments: (arguments . [(string) (template_string)] @route.path
    [(identifier) (member_expression) (arrow_function) (function_expression) (call_expression)] @route.handler .)
  (#any-of? @route.method "get" "post" "put" "patch" "delete" "head" "options" "all")
  (#match? @route.path "^.[/*]"))
(call_expression
  function: (member_expression
    object: (call_expression
      function: (member_expression object: (_) @route.owner property: (property_identifier) @_r)
      arguments: (arguments . (string) @route.path))
    property: (property_identifier) @route.method)
  arguments: (arguments (_) @route.handler .)
  (#eq? @_r "route") (#any-of? @route.method "get" "post" "put" "patch" "delete" "all"))
(call_expression
  function: (member_expression
    object: (call_expression function: (member_expression
      object: (call_expression
        function: (member_expression object: (_) @route.owner property: (property_identifier) @_r)
        arguments: (arguments . (string) @route.path))))
    property: (property_identifier) @route.method)
  arguments: (arguments (_) @route.handler .)
  (#eq? @_r "route") (#any-of? @route.method "get" "post" "put" "patch" "delete" "all"))
'''

[[rules]]
id = "express-mounts"
primitive = "ts_query"
emit = "mount"
requires = ["express","Router"]
query = '''
(call_expression
  function: (member_expression object: (_) @mount.owner property: (property_identifier) @_u)
  arguments: (arguments . [(string) (template_string) (identifier) (member_expression)] @mount.prefix
    [(identifier) (member_expression)] @mount.target)
  (#eq? @_u "use"))
(call_expression
  function: (member_expression object: (_) @mount.owner property: (property_identifier) @_u)
  arguments: (arguments . [(string) (template_string)] @mount.prefix
    (call_expression function: (identifier) @_q arguments: (arguments . (string) @mount.module)))
  (#eq? @_u "use") (#eq? @_q "require"))
(call_expression
  function: (member_expression object: (_) @mount.owner property: (property_identifier) @_u)
  arguments: (arguments . (identifier) @mount.target .)
  (#eq? @_u "use"))
'''
"#;

/// Embedded built-in Next.js pack (`nextjs`).
pub const BUILTIN_NEXTJS_TOML: &str = r#"
schema_version = 1
id = "nextjs"
name = "Next.js App & Pages Router"
languages = ["typescript", "javascript", "tsx", "jsx"]
detect_deps = ["next"]

[[rules]]
id = "nextjs-app-api-routes"
primitive = "filesystem_convention_router"
root_dirs = ["app", "src/app"]
file_names = ["route.ts", "route.js", "route.mts", "route.mjs"]
strip_route_groups = true
export_http_methods = true
default_method = "GET"
role = "producer"

[[rules]]
id = "nextjs-app-pages"
primitive = "filesystem_convention_router"
root_dirs = ["app", "src/app"]
file_names = ["page.tsx", "page.jsx", "page.ts", "page.js"]
strip_route_groups = true
export_http_methods = false
default_method = "GET"
role = "producer"

[[rules]]
id = "nextjs-pages-router"
primitive = "filesystem_convention_router"
root_dirs = ["pages", "src/pages"]
file_names = []
strip_route_groups = false
export_http_methods = false
default_method = "GET"
role = "producer"

[[rules]]
id = "nextjs-fetch-clients"
primitive = "builder_call_route"
receivers = [""]
methods = ["fetch"]
path_arg_index = 0
role = "consumer"

[[rules.tag_patterns]]
tag_name = "Link"
attr_name = "href"
http_method = "GET"

[[rules]]
id = "nextjs-router-nav"
primitive = "builder_call_route"
receivers = ["router"]
methods = ["push", "replace", "prefetch"]
path_arg_index = 0
role = "consumer"

[[rules]]
id = "nextjs-axios-clients"
primitive = "builder_call_route"
receivers = ["axios"]
methods = ["get", "post", "put", "patch", "delete"]
path_arg_index = 0
role = "consumer"
"#;

/// Embedded built-in FastAPI pack (`fastapi`).
pub const BUILTIN_FASTAPI_TOML: &str = r#"
schema_version = 1
id = "fastapi"
name = "FastAPI / Starlette"
languages = ["python"]
detect_deps = ["fastapi", "starlette"]

[[rules]]
id = "fastapi-decorator-routes"
primitive = "attribute_route"
attributes = ["app.get", "app.post", "app.put", "app.patch", "app.delete", "router.get", "router.post", "router.put", "router.patch", "router.delete", "get", "post", "put", "patch", "delete"]
path_arg_index = 0
path_named_arg = "path"
role = "producer"

[[rules]]
id = "fastapi-depends-di"
primitive = "di_binding"
consume_calls = ["Depends"]
key_arg_index = 0

[[rules]]
id = "fastapi-routes"
primitive = "ts_query"
emit = "route"
default_method = "GET"
requires = ["fastapi","starlette","APIRouter"]
query = '''
(decorated_definition
  (decorator (call
    function: (attribute object: (_) @route.owner attribute: (identifier) @route.method)
    arguments: (argument_list . (string) @route.path)))
  definition: (function_definition name: (identifier) @route.handler)
  (#any-of? @route.method "get" "post" "put" "patch" "delete" "head" "options"))
(decorated_definition
  (decorator (call
    function: (attribute object: (_) @route.owner attribute: (identifier) @route.method)
    arguments: (argument_list (keyword_argument name: (identifier) @_k value: (string) @route.path))))
  definition: (function_definition name: (identifier) @route.handler)
  (#any-of? @route.method "get" "post" "put" "patch" "delete" "head" "options")
  (#any-of? @_k "path" "rule"))
(decorated_definition
  (decorator (call
    function: (attribute object: (_) @route.owner attribute: (identifier) @_r)
    arguments: (argument_list . (string) @route.path)))
  definition: (function_definition name: (identifier) @route.handler)
  (#any-of? @_r "api_route" "route"))
(decorated_definition
  (decorator (call
    function: (attribute object: (_) @route.owner attribute: (identifier) @_r)
    arguments: (argument_list (keyword_argument name: (identifier) @_k value: (string) @route.path))))
  definition: (function_definition name: (identifier) @route.handler)
  (#any-of? @_r "api_route" "route")
  (#any-of? @_k "path" "rule"))
(call
  function: (attribute object: (_) @route.owner attribute: (identifier) @_r)
  arguments: (argument_list . (string) @route.path . [(identifier) (attribute)] @route.handler)
  (#any-of? @_r "add_api_route" "add_route"))
(call
  function: (attribute object: (_) @route.owner attribute: (identifier) @_r)
  arguments: (argument_list . (string) @route.path
    (keyword_argument name: (identifier) @_h value: (_) @route.handler))
  (#any-of? @_r "add_api_route" "add_route")
  (#any-of? @_h "endpoint" "route"))
(call
  function: (attribute object: (_) @route.owner attribute: (identifier) @_r)
  arguments: (argument_list
    (keyword_argument name: (identifier) @_p value: (string) @route.path)
    (keyword_argument name: (identifier) @_h value: (_) @route.handler))
  (#any-of? @_r "add_api_route" "add_route")
  (#any-of? @_p "path" "rule")
  (#any-of? @_h "endpoint" "route"))
(call
  function: (attribute object: (_) @route.owner attribute: (identifier) @_r)
  arguments: (argument_list
    (keyword_argument name: (identifier) @_h value: (_) @route.handler)
    (keyword_argument name: (identifier) @_p value: (string) @route.path))
  (#any-of? @_r "add_api_route" "add_route")
  (#any-of? @_p "path" "rule")
  (#any-of? @_h "endpoint" "route"))
'''

[[rules]]
id = "fastapi-routers"
primitive = "ts_query"
emit = "mount"
requires = ["APIRouter"]
query = '''
(assignment
  left: (identifier) @mount.target
  right: (call function: (_) @_c
    arguments: (argument_list (keyword_argument name: (identifier) @_k value: (_) @mount.prefix)))
  (#match? @_c "(^|\\.)APIRouter$") (#eq? @_k "prefix"))
'''

[[rules]]
id = "fastapi-include-router"
primitive = "ts_query"
emit = "mount"
requires = ["include_router"]
query = '''
(call
  function: (attribute object: (_) @mount.owner attribute: (identifier) @_i)
  arguments: (argument_list . [(identifier) (attribute)] @mount.target
    (keyword_argument name: (identifier) @_k value: (_) @mount.prefix))
  (#eq? @_i "include_router") (#eq? @_k "prefix"))
(call
  function: (attribute object: (_) @mount.owner attribute: (identifier) @_i)
  arguments: (argument_list . [(identifier) (attribute)] @mount.target)
  (#eq? @_i "include_router"))
'''
"#;

/// Embedded built-in Go Gin pack (`gin`).
pub const BUILTIN_GIN_TOML: &str = r#"
schema_version = 1
id = "gin"
name = "Go Gin HTTP Router"
languages = ["go"]
detect_deps = ["github.com/gin-gonic/gin", "gin"]

[[rules]]
id = "gin-builder-routes"
primitive = "builder_call_route"
receivers = ["r", "router", "engine", "group", "api", "v1", "v2", "g"]
methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "Any"]
case_insensitive_method = false
path_arg_index = 0
handler_arg_index = 1
role = "producer"

[[rules]]
id = "gin-routes"
primitive = "ts_query"
emit = "route"
requires = ["gin-gonic/gin"]
query = '''
(call_expression
  function: (selector_expression operand: (_) @route.owner field: (field_identifier) @route.method)
  arguments: (argument_list . [(interpreted_string_literal) (raw_string_literal)] @route.path . (_) @route.handler)
  (#match? @route.method "^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|Any)$") (#match? @route.path "^.([A-Z]+ )?/|^..$"))
'''

[[rules]]
id = "gin-groups"
primitive = "ts_query"
emit = "mount"
requires = ["gin-gonic/gin"]
query = '''
(short_var_declaration
  left: (expression_list . (identifier) @mount.target)
  right: (expression_list . (call_expression
    function: (selector_expression operand: (_) @mount.owner field: (field_identifier) @_g)
    arguments: (argument_list . [(interpreted_string_literal) (raw_string_literal)] @mount.prefix)))
  (#eq? @_g "Group"))
'''
"#;

/// Embedded built-in Rust Axum / Actix-Web pack (`axum`).
pub const BUILTIN_AXUM_TOML: &str = r#"
schema_version = 1
id = "axum"
name = "Rust Axum & Actix-Web"
languages = ["rust"]
detect_deps = ["axum", "actix-web"]

[[rules]]
id = "axum-actix-attr-routes"
primitive = "attribute_route"
attributes = ["get", "post", "put", "patch", "delete", "head", "options"]
path_arg_index = 0
role = "producer"

[[rules]]
id = "axum-builder-routes"
primitive = "builder_call_route"
receivers = ["Router", "router", "app"]
methods = ["route"]
path_arg_index = 0
handler_arg_index = 1
http_method_override = "ANY"
role = "producer"

[[rules]]
id = "axum-state-di"
primitive = "di_binding"
provide_calls = ["with_state"]
consume_calls = ["State"]
key_arg_index = 0

[[rules]]
id = "axum-routes"
primitive = "ts_query"
emit = "route"
requires = ["axum","actix_web"]
query = '''
(call_expression
  function: (field_expression value: (_) @route.owner field: (field_identifier) @_r)
  arguments: (arguments . (string_literal) @route.path . (_) @route.chain)
  (#eq? @_r "route"))
(call_expression
  function: (field_expression
    value: (call_expression function: (_) @_s arguments: (arguments . (string_literal) @route.path))
    field: (field_identifier) @_r)
  arguments: (arguments . (_) @route.chain)
  (#match? @_s "(^|::)resource$") (#eq? @_r "route"))
'''

[[rules]]
id = "axum-nest"
primitive = "ts_query"
emit = "mount"
requires = ["axum"]
query = '''
(call_expression
  function: (field_expression value: (_) @mount.owner field: (field_identifier) @_n)
  arguments: (arguments . (string_literal) @mount.prefix . [(identifier) (call_expression)] @mount.target)
  (#any-of? @_n "nest" "nest_service"))
(call_expression
  function: (field_expression value: (_) @mount.owner field: (field_identifier) @_n)
  arguments: (arguments . [(identifier) (call_expression)] @mount.target)
  (#eq? @_n "merge"))
'''

[[rules]]
id = "axum-inline-nest"
primitive = "ts_query"
emit = "scope"
requires = ["axum"]
query = '''
(call_expression
  function: (field_expression field: (field_identifier) @_n)
  arguments: (arguments . (string_literal) @scope.prefix . (call_expression function: (field_expression)) @scope.body)
  (#eq? @_n "nest"))
'''
"#;

/// Embedded built-in Java/Kotlin Spring pack (`spring`).
pub const BUILTIN_SPRING_TOML: &str = r#"
schema_version = 1
id = "spring"
name = "Spring Boot Web & DI"
languages = ["java", "kotlin"]
detect_deps = ["org.springframework.boot", "spring-web", "spring-webmvc", "spring-boot-starter-web"]

[[rules]]
id = "spring-mapping-routes"
primitive = "attribute_route"
attributes = ["GetMapping", "PostMapping", "PutMapping", "PatchMapping", "DeleteMapping", "RequestMapping"]
class_prefix_attrs = ["RequestMapping", "RestController", "Controller"]
path_arg_index = 0
path_named_arg = "value"
role = "producer"

[[rules]]
id = "spring-di-bindings"
primitive = "di_binding"
provide_attrs = ["Service", "Component", "Repository", "Bean"]
consume_attrs = ["Autowired", "Inject"]
"#;

/// Embedded built-in SQL migrations & ORM pack (`sql-migrations`).
pub const BUILTIN_SQL_MIGRATIONS_TOML: &str = r#"
schema_version = 1
id = "sql-migrations"
name = "SQL Migrations & ORM Table Bindings"
languages = ["sql", "prisma", "typescript", "javascript", "python", "go", "rust", "ruby", "java", "csharp"]
detect_deps = []

[[rules]]
id = "sql-ddl-and-orm"
primitive = "orm_and_sql_table"
schema_kinds = ["sql_create_table", "sql_alter_table", "sql_drop_table", "orm_model"]
model_attrs = ["Entity", "Table", "table"]
define_calls = ["pgTable", "mysqlTable", "sqliteTable", "defineTable"]
query_calls = ["Table", "from", "query", "findMany", "findUnique", "selectFrom", "insertInto"]
table_arg_index = 0
emit_migrations = true
role = "schema"
"#;

/// Embedded built-in gRPC, GraphQL, WebSocket, and async topic pack (`grpc-async`).
pub const BUILTIN_GRPC_ASYNC_TOML: &str = r#"
schema_version = 1
id = "grpc-async"
name = "gRPC, GraphQL, WebSocket & Async Topics"
languages = ["proto", "graphql", "typescript", "javascript", "tsx", "jsx", "go", "rust", "python", "java", "csharp"]
detect_deps = []

[[rules]]
id = "grpc-proto-and-calls"
primitive = "async_topic_and_rpc"
channel = "grpc"
produce_calls = ["registerService", "addService", "serveGrpc"]
consume_calls = ["invokeGrpc", "grpcCall"]
schema_kinds = ["proto_rpc"]
match_literals = true

[[rules]]
id = "async-topics-queues"
primitive = "async_topic_and_rpc"
channel = "topic"
produce_calls = ["publish", "produce", "enqueue", "sendMessage", "emitEvent", "send_to_queue"]
consume_calls = ["subscribe", "consume", "processQueue", "onEvent"]
key_arg_index = 0
match_literals = true

[[rules]]
id = "graphql-operations"
primitive = "async_topic_and_rpc"
channel = "graph_ql"
schema_kinds = ["graph_ql_query", "graph_ql_mutation", "graph_ql_subscription"]
consume_calls = ["useQuery", "useMutation", "gqlQuery"]
match_literals = true

[[rules]]
id = "websocket-events"
primitive = "async_topic_and_rpc"
channel = "web_socket"
receivers = ["io", "socket", "ws", "wss"]
produce_calls = ["emit", "broadcast"]
consume_calls = ["on", "once"]
key_arg_index = 0
match_literals = true

[[rules]]
id = "universal-http-fetch-clients"
primitive = "builder_call_route"
receivers = ["", "window", "globalThis", "axios", "api", "http", "client"]
methods = ["fetch"]
path_arg_index = 0
role = "consumer"
"#;

/// Embedded built-in environment configuration pack (`env-config`).
///
/// SECURITY INVARIANT: every extracted key passes through `EnvKeyOnly::sanitize`, stripping
/// secret values and retaining ONLY key names + file:line + role.
pub const BUILTIN_ENV_CONFIG_TOML: &str = r#"
schema_version = 1
id = "env-config"
name = "Sanitized Environment Keys (Key-Only)"
languages = []
detect_deps = []

[[rules]]
id = "env-keys-and-calls"
primitive = "async_topic_and_rpc"
channel = "env"
receivers = ["env", "std::env", "os", "process.env", "ENV"]
produce_calls = ["set_var", "setenv", "Setenv"]
consume_calls = ["var", "var_os", "getenv", "Getenv", "LookupEnv", "fetch", "get"]
key_arg_index = 0
match_literals = true
"#;

/// All embedded built-in framework packs as `(id, toml_source)` pairs.
#[must_use]
pub const fn builtin_pack_tomls() -> &'static [(&'static str, &'static str)] {
    &[
        ("express", BUILTIN_EXPRESS_TOML),
        ("nextjs", BUILTIN_NEXTJS_TOML),
        ("fastapi", BUILTIN_FASTAPI_TOML),
        ("gin", BUILTIN_GIN_TOML),
        ("axum", BUILTIN_AXUM_TOML),
        ("spring", BUILTIN_SPRING_TOML),
        ("sql-migrations", BUILTIN_SQL_MIGRATIONS_TOML),
        ("grpc-async", BUILTIN_GRPC_ASYNC_TOML),
        ("env-config", BUILTIN_ENV_CONFIG_TOML),
        ("angular", include_str!("packs/angular.toml")),
        ("aspnet", include_str!("packs/aspnet.toml")),
        ("astro", include_str!("packs/astro.toml")),
        ("codeigniter", include_str!("packs/codeigniter.toml")),
        ("django", include_str!("packs/django.toml")),
        ("drupal", include_str!("packs/drupal.toml")),
        ("elysia", include_str!("packs/elysia.toml")),
        ("expo", include_str!("packs/expo.toml")),
        ("flask", include_str!("packs/flask.toml")),
        ("go-http", include_str!("packs/go-http.toml")),
        ("goframe", include_str!("packs/goframe.toml")),
        ("http-clients", include_str!("packs/http-clients.toml")),
        ("env-overlays", include_str!("packs/env-overlays.toml")),
        ("orm-overlays", include_str!("packs/orm-overlays.toml")),
        ("injections", include_str!("packs/injections.toml")),
        ("laravel", include_str!("packs/laravel.toml")),
        ("nestjs", include_str!("packs/nestjs.toml")),
        ("nuxt", include_str!("packs/nuxt.toml")),
        ("play", include_str!("packs/play.toml")),
        ("rails", include_str!("packs/rails.toml")),
        ("razor", include_str!("packs/razor.toml")),
        ("react", include_str!("packs/react.toml")),
        ("react-router", include_str!("packs/react-router.toml")),
        ("sveltekit", include_str!("packs/sveltekit.toml")),
        ("tanstack-router", include_str!("packs/tanstack-router.toml")),
        ("tauri", include_str!("packs/tauri.toml")),
        ("vapor", include_str!("packs/vapor.toml")),
        ("vue-router", include_str!("packs/vue-router.toml")),
    ]
}
