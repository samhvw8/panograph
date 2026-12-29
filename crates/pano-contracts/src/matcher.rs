//! Contract evaluation engine, HTTP/gRPC/SQL/topic/env normalization, cross-tier contract
//! linking (`link_contracts`), and drift detection.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use pano_core::{ContractKind, FileId};
use serde::{Deserialize, Serialize};

use crate::escape::{
    ContractKeyRewrite, CustomFrameworkPack, MigrationStepKind, TableMigrationTimeline,
    default_escape_hatches,
};
use crate::facts::{
    AttrFact, EnvAccessRole, EnvKeyOnly, FileFacts, LiteralKind, SchemaFactKind,
    strip_matching_quotes,
};
use crate::primitives::{AsyncChannelKind, ContractRole, RulePrimitive};
use crate::toml_pack::{ContractError, DependencySet, FrameworkPack, PackRegistry, PackRule};

/// A canonical cross-tier contract emitted from a declarative pack or escape hatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmittedContract {
    pub file_id: FileId,
    pub contract_type: ContractKind,
    pub key: String,
    pub role: ContractRole,
    pub seq_order: Option<u32>,
    pub line: u32,
    pub symbol_name: Option<String>,
    pub framework_id: String,
}

impl EmittedContract {
    /// True if this emitted contract represents a Dependency Injection binding (`di::*`).
    #[must_use]
    pub fn is_di_binding(&self) -> bool {
        self.key.starts_with("di::")
    }
}

/// Kind of cross-tier link produced by [`link_contracts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContractLinkKind {
    /// Matched `Producer <-> Consumer` across HTTP, gRPC, topics, WS, GraphQL, env, or DI.
    ProducerToConsumer,
    /// Matched SQL/ORM `Schema <-> Consumer` (table definition to query/reader).
    SchemaToConsumer,
    /// Matched SQL `Schema -> Migration` (`CREATE TABLE` to ordered `ALTER`/`DROP` migration).
    SchemaToMigration,
    /// Consecutive ordered migration chain `Migration[i] -> Migration[i+1]`.
    MigrationSequence,
}

/// A cross-tier edge connecting two contracts (e.g. route producer <-> fetch consumer).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractLink {
    pub contract_type: ContractKind,
    pub normalized_key: String,
    pub link_kind: ContractLinkKind,
    pub from: EmittedContract,
    pub to: EmittedContract,
}

/// Classification of cross-tier contract drift warnings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftKind {
    UnmatchedConsumer,
    UnmatchedProducer,
    /// The path has a producer, but none that serves the consumer's HTTP method.
    MethodDrift,
    MigrationWithoutCreateTable,
    MigrationAfterDropTable,
}

/// Diagnostic warning for unmatched consumers/producers or out-of-order migrations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftWarning {
    pub kind: DriftKind,
    pub contract_type: ContractKind,
    pub key: String,
    pub contracts: Vec<EmittedContract>,
    pub message: String,
}

/// Full output of cross-tier contract linking and drift analysis.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkReport {
    pub links: Vec<ContractLink>,
    pub drift_warnings: Vec<DriftWarning>,
}

/// Full output of running [`ContractEngine::evaluate`] over project [`FileFacts`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationResult {
    pub active_pack_ids: Vec<String>,
    pub contracts: Vec<EmittedContract>,
    pub links: Vec<ContractLink>,
    pub drift_warnings: Vec<DriftWarning>,
    pub migration_timelines: Vec<TableMigrationTimeline>,
}

/// Normalized HTTP route path plus extracted parameter names in positional order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedHttpPath {
    pub norm_path: String,
    pub param_names: Vec<String>,
}

// ============================================================================
// Canonical key builders & pure-Rust normalizers (zero `regex` dependency)
// ============================================================================

/// Build canonical HTTP contract key `http::<METHOD>::<normalized_path>`.
#[must_use]
pub fn http_contract_key(method: &str, raw_path: &str) -> String {
    let norm = normalize_http_path(raw_path);
    format!("http::{}::{}", method.trim().to_ascii_uppercase(), norm.norm_path)
}

/// Parse a canonical `http::<METHOD>::<path>` key back into `(method, path)`.
#[must_use]
pub fn parse_http_contract_key(key: &str) -> Option<(&str, &str)> {
    let rest = key.strip_prefix("http::")?;
    rest.split_once("::")
}

/// Build canonical gRPC contract key `grpc::<Service>::<Method>`.
#[must_use]
pub fn grpc_contract_key(service: &str, method: &str) -> String {
    format!("grpc::{}::{}", service.trim(), method.trim())
}

/// Build canonical SQL/ORM table contract key `table::<lowercase_name>`.
#[must_use]
pub fn table_contract_key(table: &str) -> String {
    let cleaned = strip_matching_quotes(table.trim())
        .trim_matches('`')
        .trim_matches('"')
        .trim_matches('[')
        .trim_matches(']');
    // Strip optional schema prefix like `public.users` -> `users`.
    let base = cleaned.rsplit('.').next().unwrap_or(cleaned);
    format!("table::{}", base.to_ascii_lowercase())
}

/// Build canonical async topic/queue key `topic::<name>`.
#[must_use]
pub fn topic_contract_key(topic: &str) -> String {
    format!("topic::{}", strip_matching_quotes(topic.trim()))
}

/// Build canonical WebSocket event key `ws::<event>`.
#[must_use]
pub fn ws_contract_key(event: &str) -> String {
    format!("ws::{}", strip_matching_quotes(event.trim()))
}

/// Build canonical GraphQL operation key `graphql::<Operation>::<field>`.
#[must_use]
pub fn graphql_contract_key(operation: &str, field: &str) -> String {
    format!("graphql::{}::{}", operation.trim(), field.trim())
}

/// Build canonical Temporal key `temporal::<name>`.
#[must_use]
pub fn temporal_contract_key(name: &str) -> String {
    format!("temporal::{}", strip_matching_quotes(name.trim()))
}

/// Build canonical environment key `env::<KEY>` ONLY from a structurally sanitized [`EnvKeyOnly`].
#[must_use]
pub fn env_contract_key(sanitized: &EnvKeyOnly) -> String {
    format!("env::{}", sanitized.key())
}

/// Build canonical Dependency Injection binding key `di::<ServiceName>`.
#[must_use]
pub fn di_contract_key(service: &str) -> String {
    format!("di::{}", strip_matching_quotes(service.trim()))
}

/// Join a mount prefix and child route path cleanly with a single `/`.
#[must_use]
pub fn join_route_path(prefix: &str, path: &str) -> String {
    let mut raw_a = prefix.trim();
    if let Some(scheme_idx) = raw_a.find("://") {
        let after_scheme = &raw_a[scheme_idx + 3..];
        raw_a = match after_scheme.find('/') {
            Some(slash) => &after_scheme[slash..],
            None => "",
        };
    }
    let a = raw_a.trim_end_matches('/');
    let b = path.trim().trim_start_matches('/');
    if a.is_empty() {
        if b.is_empty() {
            "/".to_owned()
        } else {
            format!("/{b}")
        }
    } else if b.is_empty() {
        if a.starts_with('/') {
            a.to_owned()
        } else {
            format!("/{a}")
        }
    } else if a.starts_with('/') {
        format!("{a}/{b}")
    } else {
        format!("/{a}/{b}")
    }
}

/// Normalize HTTP route paths across framework syntaxes so `/v2/users/:id`, `/v2/users/{id}`,
/// `/v2/users/${id}`, `/v2/users/[id]`, and `/v2/users/<int:id>` all normalize to
/// `/v2/users/{p1}`.
#[must_use]
pub fn normalize_http_path(raw: &str) -> NormalizedHttpPath {
    let mut s = strip_matching_quotes(raw.trim()).trim();

    // Strip query string and fragment (`?` or `#`).
    if let Some(cut) = s.find(['?', '#']) {
        s = &s[..cut];
    }

    // Strip full URL scheme + authority (`https://api.example.com/v2/users` -> `/v2/users`).
    if let Some(scheme_idx) = s.find("://") {
        let after_scheme = &s[scheme_idx + 3..];
        s = match after_scheme.find('/') {
            Some(slash) => &after_scheme[slash..],
            None => "/",
        };
    } else if s.starts_with("${") {
        // Strip leading template base URL variable (`${API_BASE}/v2/users/${id}` -> `/v2/users/${id}`).
        if let Some(close) = s.find('}') {
            let after = &s[close + 1..];
            if after.starts_with('/') {
                s = after;
            }
        }
    }

    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + 8);
    let mut param_names = Vec::new();
    let mut counter: usize = 0;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];

        // 1. `${expr}` inline template literal parameter
        if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(rel_end) = s[i + 2..].find('}') {
                let inner = &s[i + 2..i + 2 + rel_end];
                counter += 1;
                param_names.push(clean_param_name(inner, counter));
                out.push_str(&format!("{{p{counter}}}"));
                i += 2 + rel_end + 1;
                continue;
            }
        }

        // 2. `$ident` bare template variable
        if b == b'$' && i + 1 < bytes.len() && is_ident_start(bytes[i + 1]) {
            let start = i + 1;
            let mut end = start + 1;
            while end < bytes.len() && is_ident_continue(bytes[end]) {
                end += 1;
            }
            counter += 1;
            param_names.push(clean_param_name(&s[start..end], counter));
            out.push_str(&format!("{{p{counter}}}"));
            i = end;
            continue;
        }

        // 3. `[[...slug]]`, `[...slug]`, `[id]` (Next.js / SvelteKit / Expo Router)
        if b == b'[' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                if let Some(rel_end) = s[i + 2..].find("]]") {
                    let inner = &s[i + 2..i + 2 + rel_end];
                    counter += 1;
                    param_names.push(clean_param_name(inner, counter));
                    if inner.trim().starts_with("...") {
                        out.push_str(&format!("{{**p{counter}}}"));
                    } else {
                        out.push_str(&format!("{{p{counter}}}"));
                    }
                    i += 2 + rel_end + 2;
                    continue;
                }
            } else if let Some(rel_end) = s[i + 1..].find(']') {
                let inner = &s[i + 1..i + 1 + rel_end];
                counter += 1;
                param_names.push(clean_param_name(inner, counter));
                if inner.trim().starts_with("...") {
                    out.push_str(&format!("{{*p{counter}}}"));
                } else {
                    out.push_str(&format!("{{p{counter}}}"));
                }
                i += 1 + rel_end + 1;
                continue;
            }
        }

        // 4. `<int:id>` / `<path:subpath>` / `<id>` (Flask / Django)
        if b == b'<' {
            if let Some(rel_end) = s[i + 1..].find('>') {
                let inner = &s[i + 1..i + 1 + rel_end];
                counter += 1;
                param_names.push(clean_param_name(inner, counter));
                if inner.trim().starts_with("path:") {
                    out.push_str(&format!("{{*p{counter}}}"));
                } else {
                    out.push_str(&format!("{{p{counter}}}"));
                }
                i += 1 + rel_end + 1;
                continue;
            }
        }

        // An unknown prefix is not a parameter: it can have any number of segments.
        let unresolved = &crate::escape::UNRESOLVED_PREFIX[1..];
        if s[i..].starts_with(unresolved) {
            out.push_str(unresolved);
            i += unresolved.len();
            continue;
        }

        // 5. `{id}` / `{id:int}` / `{id:path}` / `{*filepath}` / `{**filepath}`
        if b == b'{' {
            if let Some(rel_end) = s[i + 1..].find('}') {
                let inner = &s[i + 1..i + 1 + rel_end];
                let trimmed_inner = inner.trim();
                counter += 1;
                param_names.push(clean_param_name(inner, counter));
                if trimmed_inner.starts_with("**") {
                    out.push_str(&format!("{{**p{counter}}}"));
                } else if trimmed_inner.starts_with('*') || trimmed_inner.ends_with(":path") {
                    out.push_str(&format!("{{*p{counter}}}"));
                } else {
                    out.push_str(&format!("{{p{counter}}}"));
                }
                i += 1 + rel_end + 1;
                continue;
            }
        }

        // 6. `:id` (Express / Gin / Rails / Fiber / Laravel)
        if b == b':' && i + 1 < bytes.len() && is_ident_start(bytes[i + 1]) {
            let start = i + 1;
            let mut end = start + 1;
            while end < bytes.len() && is_ident_continue(bytes[end]) {
                end += 1;
            }
            counter += 1;
            param_names.push(clean_param_name(&s[start..end], counter));
            out.push_str(&format!("{{p{counter}}}"));
            i = end;
            continue;
        }

        // 6b. `*filepath` / `/*` wildcard segment (Express / Gin / Go ServeMux)
        if b == b'*' && (i == 0 || bytes[i - 1] == b'/') {
            let mut end = i + 1;
            while end < bytes.len() && bytes[end] != b'/' {
                end += 1;
            }
            let raw_name = &s[i + 1..end];
            counter += 1;
            param_names.push(clean_param_name(
                if raw_name.is_empty() { "wildcard" } else { raw_name },
                counter,
            ));
            if end == bytes.len() {
                out.push_str(&format!("{{*p{counter}}}"));
            } else {
                out.push_str(&format!("{{p{counter}}}"));
            }
            i = end;
            continue;
        }

        // Regular UTF-8 character.
        let ch = s[i..].chars().next().unwrap_or('/');
        out.push(ch);
        i += ch.len_utf8();
    }

    // Collapse repeated slashes, ensure leading `/`, trim trailing `/` (except root).
    let mut collapsed = String::with_capacity(out.len() + 1);
    let mut prev_slash = false;
    for ch in out.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
                prev_slash = true;
            }
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    if !collapsed.starts_with('/') {
        collapsed.insert(0, '/');
    }
    while collapsed.len() > 1 && collapsed.ends_with('/') {
        collapsed.pop();
    }

    NormalizedHttpPath {
        norm_path: collapsed,
        param_names,
    }
}

fn clean_param_name(raw: &str, counter: usize) -> String {
    let trimmed = raw.trim();
    // Handle `<int:id>` or `{id:uuid}`: if `type:name`, take right side unless left looks like name.
    let part = match trimmed.split_once(':') {
        Some((lhs, rhs)) => {
            let l = lhs.trim();
            let r = rhs.trim();
            if matches!(l, "int" | "str" | "string" | "uuid" | "path" | "float" | "slug") && !r.is_empty() {
                r
            } else if !l.is_empty() {
                l
            } else {
                r
            }
        }
        None => trimmed,
    };
    let no_dots = part.trim_start_matches("...").trim();
    if no_dots.is_empty() {
        format!("p{counter}")
    } else {
        no_dots.to_owned()
    }
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Filter out obvious filesystem paths and static assets when matching builder HTTP routes.
#[must_use]
pub fn is_plausible_http_route_path(raw: &str) -> bool {
    let s = strip_matching_quotes(raw.trim()).trim();
    if s.is_empty() || s.contains('\n') || s.contains('\r') {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return true;
    }
    if s.starts_with("${") && s.contains('/') {
        return true;
    }
    if s.contains("://") || !s.starts_with('/') {
        return false;
    }
    let path_only = match s.find(['?', '#']) {
        Some(idx) => &s[..idx],
        None => s,
    };
    let first_seg = path_only
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("");
    const FS_ROOTS: &[&str] = &[
        "etc", "usr", "var", "tmp", "private", "proc", "sys", "dev", "Users", "Volumes",
    ];
    !FS_ROOTS.contains(&first_seg)
}

/// Extract a deterministic numeric migration order from a migration file path.
///
/// Supports:
/// - Numeric prefixes: `migrations/0001_create_users.sql` -> `Some(1)`
/// - Flyway prefixes: `db/V12__add_email.sql` -> `Some(12)`
/// - 14-digit timestamps: `20260115123045_alter.sql` -> monotonically compressed `u32`
#[must_use]
pub fn extract_migration_seq(rel_path: &str) -> Option<u32> {
    let base = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let candidate = base
        .strip_prefix('V')
        .or_else(|| base.strip_prefix('v'))
        .filter(|rest| rest.as_bytes().first().is_some_and(u8::is_ascii_digit))
        .unwrap_or(base);

    let digit_len = candidate
        .bytes()
        .take_while(u8::is_ascii_digit)
        .count();
    if digit_len == 0 {
        return None;
    }
    let digits = &candidate[..digit_len];
    if let Ok(val) = digits.parse::<u32>() {
        return Some(val);
    }
    // Monotonic compression for 12-14 digit YYYYMMDDHHMMSS timestamps that exceed u32::MAX.
    if digits.len() >= 12 {
        let year = digits[0..4].parse::<u32>().ok()?.saturating_sub(1970);
        let month = digits[4..6].parse::<u32>().ok()?.min(12);
        let day = digits[6..8].parse::<u32>().ok()?.min(31);
        let hour = digits[8..10].parse::<u32>().ok()?.min(24);
        let min = digits[10..12].parse::<u32>().ok()?.min(60);
        let sec = if digits.len() >= 14 {
            digits[12..14].parse::<u32>().ok()?.min(60)
        } else {
            0
        };
        let approx_secs = year
            .saturating_mul(32_140_800)
            .saturating_add(month.saturating_mul(2_678_400))
            .saturating_add(day.saturating_mul(86_400))
            .saturating_add(hour.saturating_mul(3_600))
            .saturating_add(min.saturating_mul(60))
            .saturating_add(sec);
        return Some(approx_secs.max(1));
    }
    None
}

// ============================================================================
// Declarative Pack Evaluation over FileFacts
// ============================================================================

/// Evaluate a single [`FrameworkPack`] over one [`FileFacts`] record.
#[must_use]
pub fn evaluate_pack_on_file(pack: &FrameworkPack, file: &FileFacts) -> Vec<EmittedContract> {
    // Query facts carry their pack id, and a Vue or Astro file holds TypeScript parts, so the
    // file-language gate below does not apply to them.
    let mut emitted = Vec::new();
    eval_ts_query_facts(pack, file, &mut emitted);
    if !pack.matches_language(&file.language) {
        return emitted;
    }
    for rule in &pack.rules {
        if !rule.languages.is_empty()
            && !rule
                .languages
                .iter()
                .any(|l| l.eq_ignore_ascii_case(&file.language))
        {
            continue;
        }
        evaluate_rule_on_file(pack, rule, file, &mut emitted);
    }
    emitted
}

/// Turn the facts that this pack's `ts_query` rules produced into contracts.
fn eval_ts_query_facts(pack: &FrameworkPack, file: &FileFacts, out: &mut Vec<EmittedContract>) {
    let mut push = |contract_type, key, role, line, symbol_name| {
        out.push(EmittedContract {
            file_id: file.file_id,
            contract_type,
            key,
            role,
            seq_order: None,
            line,
            symbol_name,
            framework_id: pack.id.clone(),
        });
    };
    for r in file.routes.iter().filter(|r| r.pack_id == pack.id) {
        push(
            ContractKind::Http,
            http_contract_key(&r.method, &r.path),
            r.role,
            r.line,
            r.handler.clone().or_else(|| r.owner_scope.clone()),
        );
    }
    // Calls on an unconfirmed receiver or with an unresolved cross-file prefix constant wait for
    // `RouterMountPack`, which can see every file in the workspace.
    for c in file
        .client_calls
        .iter()
        .filter(|c| c.confirmed && c.prefix_symbol.is_none() && c.pack_id == pack.id)
    {
        push(
            ContractKind::Http,
            http_contract_key(&c.method, &c.url),
            ContractRole::Consumer,
            c.line,
            c.enclosing_symbol.clone(),
        );
    }
    for t in file.topic_events.iter().filter(|t| t.pack_id == pack.id) {
        push(t.contract_kind, t.key.clone(), t.role, t.line, t.symbol.clone());
    }
}

fn evaluate_rule_on_file(
    pack: &FrameworkPack,
    rule: &PackRule,
    file: &FileFacts,
    out: &mut Vec<EmittedContract>,
) {
    match &rule.primitive {
        RulePrimitive::AttributeRoute {
            attributes,
            method_map,
            default_method,
            class_prefix_attrs,
            path_arg_index,
            path_named_arg,
            role,
        } => {
            eval_attribute_route(
                pack,
                file,
                attributes,
                method_map,
                default_method.as_deref(),
                class_prefix_attrs,
                *path_arg_index,
                path_named_arg.as_deref(),
                *role,
                out,
            );
        }

        RulePrimitive::BuilderCallRoute {
            receivers,
            methods,
            case_insensitive_method,
            path_arg_index,
            handler_arg_index,
            http_method_override,
            tag_patterns,
            role,
        } => {
            eval_builder_call_route(
                pack,
                file,
                receivers,
                methods,
                *case_insensitive_method,
                *path_arg_index,
                *handler_arg_index,
                http_method_override.as_deref(),
                tag_patterns,
                *role,
                out,
            );
        }

        RulePrimitive::FilesystemConventionRouter {
            root_dirs,
            file_names,
            strip_route_groups,
            url_prefix,
            export_http_methods,
            default_method,
            role,
        } => {
            eval_fs_convention_router(
                pack,
                file,
                root_dirs,
                file_names,
                *strip_route_groups,
                url_prefix.as_deref(),
                *export_http_methods,
                default_method,
                *role,
                out,
            );
        }

        RulePrimitive::DiBinding {
            provide_attrs,
            consume_attrs,
            provide_calls,
            consume_calls,
            key_arg_index,
        } => {
            eval_di_binding(
                pack,
                file,
                provide_attrs,
                consume_attrs,
                provide_calls,
                consume_calls,
                *key_arg_index,
                out,
            );
        }

        RulePrimitive::OrmAndSqlTable {
            schema_kinds,
            model_attrs,
            define_calls,
            query_calls,
            table_arg_index,
            emit_migrations,
            role,
        } => {
            eval_orm_and_sql(
                pack,
                file,
                schema_kinds,
                model_attrs,
                define_calls,
                query_calls,
                *table_arg_index,
                *emit_migrations,
                *role,
                out,
            );
        }

        RulePrimitive::AsyncTopicAndRpc {
            channel,
            produce_calls,
            consume_calls,
            receivers,
            key_arg_index,
            schema_kinds,
            match_literals,
        } => {
            eval_async_topic_and_rpc(
                pack,
                file,
                *channel,
                produce_calls,
                consume_calls,
                receivers,
                *key_arg_index,
                schema_kinds,
                *match_literals,
                out,
            );
        }

        // Evaluated by `eval_ts_query_facts`: the query ran during extraction.
        RulePrimitive::TsQuery { .. } => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_attribute_route(
    pack: &FrameworkPack,
    file: &FileFacts,
    attributes: &[String],
    method_map: &[crate::primitives::MethodMapping],
    default_method: Option<&str>,
    class_prefix_attrs: &[String],
    path_arg_index: usize,
    path_named_arg: Option<&str>,
    role: ContractRole,
    out: &mut Vec<EmittedContract>,
) {
    // Collect enclosing class/controller route prefixes (`@Controller("/api")`, `@RequestMapping("/v2")`).
    let mut class_prefixes: BTreeMap<String, String> = BTreeMap::new();
    if !class_prefix_attrs.is_empty() {
        for attr in &file.attrs {
            if matches_attr_name(&attr.name, class_prefix_attrs) {
                if let Some(class_name) = &attr.target_symbol {
                    if let Some(raw_prefix) = attr.arg_named_or_pos(path_named_arg, path_arg_index) {
                        let cleaned = strip_matching_quotes(raw_prefix.trim());
                        if !cleaned.is_empty() {
                            class_prefixes.insert(class_name.clone(), cleaned.to_owned());
                        }
                    }
                }
            }
        }
    }

    for attr in &file.attrs {
        if !matches_attr_name(&attr.name, attributes) {
            continue;
        }
        // Skip class-level prefix annotations when they also appear in `attributes` (e.g. `@RequestMapping` on class).
        if attr.enclosing_symbol.is_none()
            && !class_prefix_attrs.is_empty()
            && matches_attr_name(&attr.name, class_prefix_attrs)
            && attr
                .target_symbol
                .as_ref()
                .is_some_and(|s| class_prefixes.contains_key(s))
        {
            continue;
        }

        let raw_path = attr
            .arg_named_or_pos(path_named_arg, path_arg_index)
            .map(|s| strip_matching_quotes(s.trim()))
            .unwrap_or("/");
        // `@mock.patch("app.x")` ends in a verb too; a dotted decorator route starts with `/`.
        if attr.name.contains('.') && !raw_path.is_empty() && !raw_path.starts_with('/') {
            continue;
        }

        let full_path = match attr
            .enclosing_symbol
            .as_ref()
            .and_then(|cls| class_prefixes.get(cls))
        {
            Some(prefix) => join_route_path(prefix, raw_path),
            None => raw_path.to_owned(),
        };

        let method = infer_http_method_from_attr(attr, method_map, default_method);
        out.push(EmittedContract {
            file_id: file.file_id,
            contract_type: ContractKind::Http,
            key: http_contract_key(&method, &full_path),
            role,
            seq_order: None,
            line: attr.line,
            symbol_name: attr.target_symbol.clone(),
            framework_id: pack.id.clone(),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_builder_call_route(
    pack: &FrameworkPack,
    file: &FileFacts,
    receivers: &[String],
    methods: &[String],
    case_insensitive_method: bool,
    path_arg_index: usize,
    handler_arg_index: Option<usize>,
    http_method_override: Option<&str>,
    tag_patterns: &[crate::primitives::TagRoutePattern],
    role: ContractRole,
    out: &mut Vec<EmittedContract>,
) {
    for call in &file.calls {
        if role == ContractRole::Consumer
            && !pack.is_custom
            && file.client_calls.iter().any(|c| c.line == call.line)
        {
            continue;
        }
        if !matches_receiver(call.receiver.as_deref(), receivers) {
            continue;
        }
        let method_matched = methods.iter().any(|m| {
            if case_insensitive_method {
                call.callee.eq_ignore_ascii_case(m)
            } else {
                call.callee == *m
            }
        });
        if !method_matched {
            continue;
        }

        let Some(raw_arg) = call.args.get(path_arg_index) else {
            continue;
        };
        let raw_path = strip_matching_quotes(raw_arg.trim());

        // Rails `resources :users` expands to canonical CRUD routes.
        if call.callee.eq_ignore_ascii_case("resources") && !raw_path.is_empty() {
            let base = if raw_path.starts_with('/') {
                raw_path.to_owned()
            } else {
                format!("/{}", raw_path.trim_start_matches(':'))
            };
            let item = format!("{base}/:id");
            for (verb, path) in [
                ("GET", base.as_str()),
                ("POST", base.as_str()),
                ("GET", item.as_str()),
                ("PUT", item.as_str()),
                ("DELETE", item.as_str()),
            ] {
                out.push(EmittedContract {
                    file_id: file.file_id,
                    contract_type: ContractKind::Http,
                    key: http_contract_key(verb, path),
                    role,
                    seq_order: None,
                    line: call.line,
                    symbol_name: call.enclosing_symbol.clone(),
                    framework_id: pack.id.clone(),
                });
            }
            continue;
        }

        if !is_plausible_http_route_path(raw_path) {
            continue;
        }

        let http_method = http_method_override
            .map(|m| m.to_ascii_uppercase())
            .unwrap_or_else(|| {
                if call.callee.eq_ignore_ascii_case("fetch") {
                    fetch_method_from_options(call.args.get(path_arg_index + 1).map(String::as_str))
                } else {
                    infer_http_method_from_callee(&call.callee)
                }
            });

        let symbol_name = handler_arg_index
            .and_then(|idx| call.args.get(idx))
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .or_else(|| call.enclosing_symbol.clone());

        out.push(EmittedContract {
            file_id: file.file_id,
            contract_type: ContractKind::Http,
            key: http_contract_key(&http_method, raw_path),
            role,
            seq_order: None,
            line: call.line,
            symbol_name,
            framework_id: pack.id.clone(),
        });
    }

    // Optional JSX / template tag route consumer patterns (e.g. `<Link href="/users/42">`).
    for tag in &file.tags {
        for pat in tag_patterns {
            if !tag.tag_name.eq_ignore_ascii_case(&pat.tag_name) {
                continue;
            }
            if let Some(raw_href) = tag.attr(&pat.attr_name) {
                if is_plausible_http_route_path(raw_href) {
                    out.push(EmittedContract {
                        file_id: file.file_id,
                        contract_type: ContractKind::Http,
                        key: http_contract_key(&pat.http_method, raw_href),
                        role,
                        seq_order: None,
                        line: tag.line,
                        symbol_name: tag.enclosing_symbol.clone(),
                        framework_id: pack.id.clone(),
                    });
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_fs_convention_router(
    pack: &FrameworkPack,
    file: &FileFacts,
    root_dirs: &[String],
    file_names: &[String],
    strip_route_groups: bool,
    url_prefix: Option<&str>,
    export_http_methods: bool,
    default_method: &str,
    role: ContractRole,
    out: &mut Vec<EmittedContract>,
) {
    let norm_path = file.rel_path.replace('\\', "/");

    // Match the longest matching root dir prefix (either at start or after `/`).
    let mut matched_tail: Option<&str> = None;
    for root in root_dirs {
        let r = root.trim_matches('/');
        let start_prefix = format!("{r}/");
        if let Some(tail) = norm_path.strip_prefix(&start_prefix) {
            matched_tail = Some(tail);
            break;
        }
        let nested_marker = format!("/{r}/");
        if let Some(idx) = norm_path.find(&nested_marker) {
            matched_tail = Some(&norm_path[idx + nested_marker.len()..]);
            break;
        }
    }
    let Some(tail) = matched_tail else {
        return;
    };

    let (dir_part, file_name) = match tail.rfind('/') {
        Some(idx) => (&tail[..idx], &tail[idx + 1..]),
        None => ("", tail),
    };

    // `*.vue` and `*+api.ts` match by suffix and, like an empty list, name the route by file.
    let suffix = file_names
        .iter()
        .filter_map(|f| f.strip_prefix('*'))
        .find(|s| file_name.ends_with(*s));
    if !file_names.is_empty() && suffix.is_none() && !file_names.iter().any(|f| f == file_name) {
        return;
    }
    let named_by_file = file_names.is_empty() || suffix.is_some();

    // Build URL segments from directory + optional filename stem.
    let mut segments: Vec<&str> = Vec::new();
    for seg in dir_part.split('/').filter(|s| !s.is_empty()) {
        if strip_route_groups && seg.starts_with('(') && seg.ends_with(')') {
            continue;
        }
        // Skip private Next.js folders like `_components`
        if seg.starts_with('_') {
            return;
        }
        segments.push(seg);
    }

    // For filename-based routers (`file_names` empty: Pages Router / Nuxt `server/api/`),
    // derive route segment and optional `.get`/`.post` method suffix from the filename stem.
    let mut nuxt_method: Option<String> = None;
    if named_by_file {
        // Ignore special files: Next.js `_app.tsx`, Expo `_layout.tsx` and `+not-found.tsx`.
        if file_name.starts_with(['_', '+']) {
            return;
        }
        let stem = file_name.rsplit_once('.').map_or(file_name, |(s, _)| s);
        let stem = stem.strip_suffix("+api").unwrap_or(stem);
        if stem.ends_with(".test") || stem.ends_with(".spec") || stem.ends_with(".d") {
            return;
        }
        let stem = if let Some((base, verb)) = stem.rsplit_once('.') {
            if is_http_verb(verb) {
                nuxt_method = Some(verb.to_ascii_uppercase());
                base
            } else {
                stem
            }
        } else {
            stem
        };
        if !stem.eq_ignore_ascii_case("index") && !stem.is_empty() {
            segments.push(stem);
        }
    }

    let raw_route = if segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", segments.join("/"))
    };
    let full_route = match url_prefix {
        Some(prefix) => join_route_path(prefix, &raw_route),
        None => raw_route,
    };

    // Determine exported HTTP verbs when `export_http_methods` is true.
    let mut verbs: Vec<(String, u32, Option<String>)> = Vec::new();
    if export_http_methods {
        for lit in &file.literals {
            if lit.kind == LiteralKind::ExportedHttpMethod {
                let verb = lit.value.trim().to_ascii_uppercase();
                if is_http_verb(&verb) {
                    verbs.push((verb.clone(), lit.line, Some(verb)));
                }
            }
        }
        // `export const POST = withAuth(save)`. Frameworks match the name by case, so
        // `const head = bucket.head(key)` inside a handler is not an endpoint.
        for call in &file.calls {
            if let Some(verb) = call.assigned_to.as_deref().map(str::trim)
                && !verb.contains(|c: char| c.is_ascii_lowercase())
                && is_http_verb(verb)
                && !verbs.iter().any(|(v, _, _)| v == verb)
            {
                verbs.push((verb.to_owned(), call.line, Some(verb.to_owned())));
            }
        }
    }

    if verbs.is_empty() {
        let method = nuxt_method.unwrap_or_else(|| default_method.to_ascii_uppercase());
        verbs.push((method.clone(), 1, Some(method)));
    }

    for (verb, line, symbol_name) in verbs {
        out.push(EmittedContract {
            file_id: file.file_id,
            contract_type: ContractKind::Http,
            key: http_contract_key(&verb, &full_route),
            role,
            seq_order: None,
            line,
            symbol_name,
            framework_id: pack.id.clone(),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_di_binding(
    pack: &FrameworkPack,
    file: &FileFacts,
    provide_attrs: &[String],
    consume_attrs: &[String],
    provide_calls: &[String],
    consume_calls: &[String],
    key_arg_index: usize,
    out: &mut Vec<EmittedContract>,
) {
    for attr in &file.attrs {
        if matches_attr_name(&attr.name, provide_attrs) {
            let service = attr
                .args
                .first()
                .map(|s| strip_matching_quotes(s.trim()).to_owned())
                .filter(|s| !s.is_empty())
                .or_else(|| attr.target_symbol.clone());
            if let Some(svc) = service {
                out.push(EmittedContract {
                    file_id: file.file_id,
                    contract_type: ContractKind::Topic,
                    key: di_contract_key(&svc),
                    role: ContractRole::Producer,
                    seq_order: None,
                    line: attr.line,
                    symbol_name: attr.target_symbol.clone().or(Some(svc)),
                    framework_id: pack.id.clone(),
                });
            }
        } else if matches_attr_name(&attr.name, consume_attrs) {
            let service = attr
                .args
                .first()
                .map(|s| strip_matching_quotes(s.trim()).to_owned())
                .filter(|s| !s.is_empty())
                .or_else(|| attr.target_symbol.clone());
            if let Some(svc) = service {
                out.push(EmittedContract {
                    file_id: file.file_id,
                    contract_type: ContractKind::Topic,
                    key: di_contract_key(&svc),
                    role: ContractRole::Consumer,
                    seq_order: None,
                    line: attr.line,
                    symbol_name: attr.enclosing_symbol.clone().or_else(|| attr.target_symbol.clone()),
                    framework_id: pack.id.clone(),
                });
            }
        }
    }

    for call in &file.calls {
        let role = if provide_calls.iter().any(|c| c.eq_ignore_ascii_case(&call.callee)) {
            Some(ContractRole::Producer)
        } else if consume_calls.iter().any(|c| c.eq_ignore_ascii_case(&call.callee)) {
            Some(ContractRole::Consumer)
        } else {
            None
        };
        let Some(role) = role else { continue };
        let Some(raw_svc) = call.args.get(key_arg_index) else {
            continue;
        };
        let svc = strip_matching_quotes(raw_svc.trim());
        if svc.is_empty() {
            continue;
        }
        out.push(EmittedContract {
            file_id: file.file_id,
            contract_type: ContractKind::Topic,
            key: di_contract_key(svc),
            role,
            seq_order: None,
            line: call.line,
            symbol_name: call.enclosing_symbol.clone(),
            framework_id: pack.id.clone(),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_orm_and_sql(
    pack: &FrameworkPack,
    file: &FileFacts,
    schema_kinds: &[SchemaFactKind],
    model_attrs: &[String],
    define_calls: &[String],
    query_calls: &[String],
    table_arg_index: usize,
    emit_migrations: bool,
    role: ContractRole,
    out: &mut Vec<EmittedContract>,
) {
    let file_seq = extract_migration_seq(&file.rel_path);

    for schema in &file.schemas {
        if !schema_kinds.is_empty() && !schema_kinds.contains(&schema.kind) {
            continue;
        }
        let key = table_contract_key(&schema.name);
        let seq = schema.seq_order.or(file_seq);

        match schema.kind {
            SchemaFactKind::SqlCreateTable => {
                out.push(EmittedContract {
                    file_id: file.file_id,
                    contract_type: ContractKind::Table,
                    key: key.clone(),
                    role: ContractRole::Schema,
                    seq_order: seq,
                    line: schema.line,
                    symbol_name: schema.parent.clone().or_else(|| Some(schema.name.clone())),
                    framework_id: pack.id.clone(),
                });
                if emit_migrations && seq.is_some() {
                    out.push(EmittedContract {
                        file_id: file.file_id,
                        contract_type: ContractKind::Migration,
                        key,
                        role: ContractRole::Migration,
                        seq_order: seq,
                        line: schema.line,
                        symbol_name: schema.detail.clone().or_else(|| Some("CREATE TABLE".to_owned())),
                        framework_id: pack.id.clone(),
                    });
                }
            }
            SchemaFactKind::SqlAlterTable | SchemaFactKind::SqlDropTable => {
                if emit_migrations {
                    out.push(EmittedContract {
                        file_id: file.file_id,
                        contract_type: ContractKind::Migration,
                        key,
                        role: ContractRole::Migration,
                        seq_order: seq,
                        line: schema.line,
                        symbol_name: schema.detail.clone().or_else(|| {
                            Some(match schema.kind {
                                SchemaFactKind::SqlAlterTable => "ALTER TABLE".to_owned(),
                                _ => "DROP TABLE".to_owned(),
                            })
                        }),
                        framework_id: pack.id.clone(),
                    });
                }
            }
            SchemaFactKind::OrmModel => {
                out.push(EmittedContract {
                    file_id: file.file_id,
                    contract_type: ContractKind::Table,
                    key,
                    role,
                    seq_order: None,
                    line: schema.line,
                    symbol_name: schema.parent.clone().or_else(|| Some(schema.name.clone())),
                    framework_id: pack.id.clone(),
                });
            }
            _ => {}
        }
    }

    // ORM decorators (`@Entity("users")`, `@Table(name = "users")`).
    for attr in &file.attrs {
        if !matches_attr_name(&attr.name, model_attrs) {
            continue;
        }
        let table = attr
            .arg_named_or_pos(Some("name"), 0)
            .map(|s| strip_matching_quotes(s.trim()).to_owned())
            .filter(|s| is_sql_identifier(s))
            .or_else(|| attr.target_symbol.clone());
        if let Some(table_name) = table {
            out.push(EmittedContract {
                file_id: file.file_id,
                contract_type: ContractKind::Table,
                key: table_contract_key(&table_name),
                role,
                seq_order: None,
                line: attr.line,
                symbol_name: attr.target_symbol.clone(),
                framework_id: pack.id.clone(),
            });
        }
    }

    // ORM builder definitions (`pgTable("users", ...)`) and table consumers (`from("users")`).
    let uses_drizzle = file
        .imports
        .iter()
        .any(|i| i.module_path.starts_with("drizzle-orm"));
    for (idx, call) in file.calls.iter().enumerate() {
        let call_role = if define_calls.iter().any(|c| c.eq_ignore_ascii_case(&call.callee)) {
            Some(role)
        } else if query_calls.iter().any(|c| c.eq_ignore_ascii_case(&call.callee)) {
            Some(ContractRole::Consumer)
        } else {
            None
        };
        let Some(call_role) = call_role else { continue };
        let Some(raw_table) = call.args.get(table_arg_index) else {
            continue;
        };
        let cleaned = strip_matching_quotes(raw_table.trim());
        if !is_sql_identifier(cleaned) || is_conversion_call(&file.language, call) {
            continue;
        }
        // A table is named by a string. Only Drizzle passes the table object: `from(users)`.
        if file.call_arg_is_literal(idx, table_arg_index) == Some(false) && !uses_drizzle {
            continue;
        }
        out.push(EmittedContract {
            file_id: file.file_id,
            contract_type: ContractKind::Table,
            key: table_contract_key(cleaned),
            role: call_role,
            seq_order: None,
            line: call.line,
            symbol_name: call.assigned_to.clone().or_else(|| call.enclosing_symbol.clone()),
            framework_id: pack.id.clone(),
        });
    }

    // High-signal `LiteralKind::TableName` consumers.
    for lit in &file.literals {
        if lit.kind == LiteralKind::TableName && is_sql_identifier(lit.value.trim()) {
            out.push(EmittedContract {
                file_id: file.file_id,
                contract_type: ContractKind::Table,
                key: table_contract_key(&lit.value),
                role: ContractRole::Consumer,
                seq_order: None,
                line: lit.line,
                symbol_name: lit.enclosing_symbol.clone(),
                framework_id: pack.id.clone(),
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_async_topic_and_rpc(
    pack: &FrameworkPack,
    file: &FileFacts,
    channel: AsyncChannelKind,
    produce_calls: &[String],
    consume_calls: &[String],
    receivers: &[String],
    key_arg_index: usize,
    schema_kinds: &[SchemaFactKind],
    match_literals: bool,
    out: &mut Vec<EmittedContract>,
) {
    // 1. Schema facts (`.proto` RPCs, GraphQL operations).
    for schema in &file.schemas {
        if !schema_kinds.contains(&schema.kind) {
            continue;
        }
        match (channel, schema.kind) {
            (AsyncChannelKind::Grpc, SchemaFactKind::ProtoRpc) => {
                let service = schema.parent.as_deref().unwrap_or("DefaultService");
                out.push(EmittedContract {
                    file_id: file.file_id,
                    contract_type: ContractKind::Grpc,
                    key: grpc_contract_key(service, &schema.name),
                    role: ContractRole::Producer,
                    seq_order: None,
                    line: schema.line,
                    symbol_name: Some(format!("{service}.{}", schema.name)),
                    framework_id: pack.id.clone(),
                });
            }
            (AsyncChannelKind::GraphQl, SchemaFactKind::GraphQlQuery) => {
                out.push(EmittedContract {
                    file_id: file.file_id,
                    contract_type: ContractKind::GraphQl,
                    key: graphql_contract_key("Query", &schema.name),
                    role: ContractRole::Producer,
                    seq_order: None,
                    line: schema.line,
                    symbol_name: Some(schema.name.clone()),
                    framework_id: pack.id.clone(),
                });
            }
            (AsyncChannelKind::GraphQl, SchemaFactKind::GraphQlMutation) => {
                out.push(EmittedContract {
                    file_id: file.file_id,
                    contract_type: ContractKind::GraphQl,
                    key: graphql_contract_key("Mutation", &schema.name),
                    role: ContractRole::Producer,
                    seq_order: None,
                    line: schema.line,
                    symbol_name: Some(schema.name.clone()),
                    framework_id: pack.id.clone(),
                });
            }
            (AsyncChannelKind::GraphQl, SchemaFactKind::GraphQlSubscription) => {
                out.push(EmittedContract {
                    file_id: file.file_id,
                    contract_type: ContractKind::GraphQl,
                    key: graphql_contract_key("Subscription", &schema.name),
                    role: ContractRole::Producer,
                    seq_order: None,
                    line: schema.line,
                    symbol_name: Some(schema.name.clone()),
                    framework_id: pack.id.clone(),
                });
            }
            _ => {}
        }
    }

    // 2. Call-site producers and consumers. `line_roles` records what each line already is, so
    // that the literal scan below never adds the opposite role to the same call site.
    let named_channel = matches!(channel, AsyncChannelKind::Topic | AsyncChannelKind::WebSocket);
    let mut line_roles: BTreeMap<u32, ContractRole> = BTreeMap::new();
    let mut emitted_lines: BTreeSet<u32> = BTreeSet::new();
    for (idx, call) in file.calls.iter().enumerate() {
        let call_role = if produce_calls.iter().any(|c| c.eq_ignore_ascii_case(&call.callee)) {
            Some(ContractRole::Producer)
        } else if consume_calls.iter().any(|c| c.eq_ignore_ascii_case(&call.callee)) {
            Some(ContractRole::Consumer)
        } else {
            None
        };
        let Some(call_role) = call_role else { continue };
        line_roles.entry(call.line).or_insert(call_role);
        if !matches_receiver(call.receiver.as_deref(), receivers) {
            continue;
        }
        let raw_key = if named_channel {
            channel_name_arg(file, idx, key_arg_index)
        } else {
            call.args.get(key_arg_index).map(String::as_str)
        };
        let Some(raw_key) = raw_key else {
            continue;
        };
        emitted_lines.insert(call.line);

        emit_channel_contract(
            pack,
            file.file_id,
            channel,
            raw_key,
            call_role,
            call.line,
            call.enclosing_symbol.clone(),
            out,
        );
    }

    // 3. Matching high-signal literals (including sanitized `EnvKey`).
    if match_literals {
        for lit in &file.literals {
            if named_channel && (emitted_lines.contains(&lit.line) || is_context_arg(&lit.value)) {
                continue;
            }
            let named_role = line_roles
                .get(&lit.line)
                .copied()
                .unwrap_or(ContractRole::Consumer);
            match (channel, lit.kind) {
                (AsyncChannelKind::Env, LiteralKind::EnvKey(env_role)) => {
                    let role = match env_role {
                        EnvAccessRole::Define => ContractRole::Producer,
                        EnvAccessRole::Read => ContractRole::Consumer,
                    };
                    // ALWAYS sanitize through `EnvKeyOnly` so even manually constructed literals
                    // can never leak a secret value into an `EmittedContract`.
                    if let Ok(sanitized) =
                        EnvKeyOnly::sanitize(&lit.value, env_role, file.file_id, lit.line)
                    {
                        out.push(EmittedContract {
                            file_id: file.file_id,
                            contract_type: ContractKind::Env,
                            key: env_contract_key(&sanitized),
                            role,
                            seq_order: None,
                            line: lit.line,
                            symbol_name: lit.enclosing_symbol.clone(),
                            framework_id: pack.id.clone(),
                        });
                    }
                }
                (AsyncChannelKind::Topic, LiteralKind::TopicName) => {
                    emit_channel_contract(
                        pack,
                        file.file_id,
                        channel,
                        &lit.value,
                        named_role,
                        lit.line,
                        lit.enclosing_symbol.clone(),
                        out,
                    );
                }
                (AsyncChannelKind::Grpc, LiteralKind::GrpcMethod) => {
                    emit_channel_contract(
                        pack,
                        file.file_id,
                        channel,
                        &lit.value,
                        ContractRole::Consumer,
                        lit.line,
                        lit.enclosing_symbol.clone(),
                        out,
                    );
                }
                (AsyncChannelKind::GraphQl, LiteralKind::GraphQlField) => {
                    emit_channel_contract(
                        pack,
                        file.file_id,
                        channel,
                        &lit.value,
                        ContractRole::Consumer,
                        lit.line,
                        lit.enclosing_symbol.clone(),
                        out,
                    );
                }
                (AsyncChannelKind::WebSocket, LiteralKind::WebSocketEvent) => {
                    emit_channel_contract(
                        pack,
                        file.file_id,
                        channel,
                        &lit.value,
                        named_role,
                        lit.line,
                        lit.enclosing_symbol.clone(),
                        out,
                    );
                }
                _ => {}
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_channel_contract(
    pack: &FrameworkPack,
    file_id: FileId,
    channel: AsyncChannelKind,
    raw_value: &str,
    role: ContractRole,
    line: u32,
    symbol_name: Option<String>,
    out: &mut Vec<EmittedContract>,
) {
    let cleaned = strip_matching_quotes(raw_value.trim());
    if cleaned.is_empty() {
        return;
    }

    match channel {
        AsyncChannelKind::Env => {
            let env_role = match role {
                ContractRole::Producer | ContractRole::Schema => EnvAccessRole::Define,
                ContractRole::Consumer | ContractRole::Migration => EnvAccessRole::Read,
            };
            if let Ok(sanitized) = EnvKeyOnly::sanitize(cleaned, env_role, file_id, line) {
                out.push(EmittedContract {
                    file_id,
                    contract_type: ContractKind::Env,
                    key: env_contract_key(&sanitized),
                    role,
                    seq_order: None,
                    line,
                    symbol_name,
                    framework_id: pack.id.clone(),
                });
            }
        }
        AsyncChannelKind::Topic => {
            out.push(EmittedContract {
                file_id,
                contract_type: ContractKind::Topic,
                key: topic_contract_key(cleaned),
                role,
                seq_order: None,
                line,
                symbol_name,
                framework_id: pack.id.clone(),
            });
        }
        AsyncChannelKind::Grpc => {
            let (service, method) = split_grpc_service_method(cleaned);
            if !method.is_empty() {
                out.push(EmittedContract {
                    file_id,
                    contract_type: ContractKind::Grpc,
                    key: grpc_contract_key(service, method),
                    role,
                    seq_order: None,
                    line,
                    symbol_name,
                    framework_id: pack.id.clone(),
                });
            }
        }
        AsyncChannelKind::GraphQl => {
            let (op, field) = match cleaned.split_once('.') {
                Some((o, f)) => (o, f),
                None => ("Query", cleaned),
            };
            out.push(EmittedContract {
                file_id,
                contract_type: ContractKind::GraphQl,
                key: graphql_contract_key(op, field),
                role,
                seq_order: None,
                line,
                symbol_name,
                framework_id: pack.id.clone(),
            });
        }
        AsyncChannelKind::WebSocket => {
            out.push(EmittedContract {
                file_id,
                contract_type: ContractKind::Ws,
                key: ws_contract_key(cleaned),
                role,
                seq_order: None,
                line,
                symbol_name,
                framework_id: pack.id.clone(),
            });
        }
        AsyncChannelKind::Temporal => {
            out.push(EmittedContract {
                file_id,
                contract_type: ContractKind::Temporal,
                key: temporal_contract_key(cleaned),
                role,
                seq_order: None,
                line,
                symbol_name,
                framework_id: pack.id.clone(),
            });
        }
    }
}

/// The argument that names the topic of `calls[idx]`: the one at `key_index`, or the next one
/// when that is a Go `context.Context`. `None` when the name is not a string.
fn channel_name_arg(file: &FileFacts, idx: usize, key_index: usize) -> Option<&str> {
    let args = &file.calls.get(idx)?.args;
    let literal = |i| file.call_arg_is_literal(idx, i);
    let mut i = key_index;
    if literal(i) != Some(true) && args.get(i)?.trim() != "topic" && is_context_arg(&args[i]) {
        i += 1;
    }
    let raw = args.get(i)?;
    (literal(i) != Some(false) && !is_context_arg(raw)).then_some(raw.as_str())
}

/// Arguments that stand for a request context or an unresolved variable, never a topic name.
fn is_context_arg(raw: &str) -> bool {
    let s = raw.trim();
    matches!(s, "ctx" | "context" | "topic")
        || s.starts_with("context.")
        || s.ends_with(".Context()")
        || s.ends_with(".ctx")
}

/// `name` or `schema.name`, with optional identifier quotes.
fn is_sql_identifier(raw: &str) -> bool {
    raw.split('.').all(|part| {
        let p = part.trim_matches(|c| matches!(c, '"' | '`' | '[' | ']'));
        p.bytes().next().is_some_and(is_ident_start) && p.bytes().all(is_ident_continue)
    })
}

/// `String::from(x)`, `Array.from(x)` and Rust/Go `query(x)` share a name with query builders.
fn is_conversion_call(language: &str, call: &crate::facts::CallFact) -> bool {
    let systems = matches!(language, "rust" | "go");
    match call.callee.as_str() {
        "from" => {
            systems
                || call.receiver.as_deref().is_some_and(|r| {
                    let last = r.rsplit(['.', ':']).next().unwrap_or(r);
                    last.starts_with(|c: char| c.is_ascii_uppercase())
                })
        }
        "query" => systems,
        _ => false,
    }
}

/// HTTP verb of `fetch(url, options)` from the text of `options`.
///
/// No options, or an object literal without `method`, is `GET`. A value the text does not
/// decide (a variable, a spread, a computed method) is `ANY`.
fn fetch_method_from_options(options: Option<&str>) -> String {
    const DYNAMIC: &str = "ANY";
    let Some(raw) = options.map(str::trim).filter(|s| !s.is_empty()) else {
        return "GET".to_owned();
    };
    let Some(body) = raw.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return DYNAMIC.to_owned();
    };
    let mut method = "GET".to_owned();
    for field in split_top_level(body) {
        let field = field.trim();
        if field.starts_with("...") || field == "method" {
            method = DYNAMIC.to_owned();
        } else if let Some((key, value)) = field.split_once(':')
            && strip_matching_quotes(key.trim()) == "method"
        {
            let value = value.trim();
            let verb = strip_matching_quotes(value);
            method = if verb.len() < value.len() && is_http_verb(verb) {
                verb.to_ascii_uppercase()
            } else {
                DYNAMIC.to_owned()
            };
        }
    }
    method
}

/// Split at commas outside brackets and quotes.
fn split_top_level(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut depth, mut start, mut quote) = (0usize, 0usize, None);
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match (quote, c) {
            (Some(_), '\\') => escaped = true,
            (Some(q), _) if q == c => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'' | '`') => quote = Some(c),
            (None, '(' | '[' | '{') => depth += 1,
            (None, ')' | ']' | '}') => depth = depth.saturating_sub(1),
            (None, ',') if depth == 0 => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    parts
}

fn split_grpc_service_method(raw: &str) -> (&str, &str) {
    let trimmed = raw.trim().trim_start_matches('/');
    if let Some((svc, method)) = trimmed.split_once('/') {
        return (svc.trim(), method.trim());
    }
    if let Some((svc, method)) = trimmed.rsplit_once("::") {
        return (svc.trim(), method.trim());
    }
    if let Some((svc, method)) = trimmed.rsplit_once('.') {
        return (svc.trim(), method.trim());
    }
    ("DefaultService", trimmed)
}

fn matches_attr_name(attr_name: &str, patterns: &[String]) -> bool {
    let cleaned = attr_name.trim().trim_start_matches('@');
    patterns.iter().any(|pat| {
        cleaned.eq_ignore_ascii_case(pat)
            || cleaned
                .rsplit_once('.')
                .is_some_and(|(_, tail)| tail.eq_ignore_ascii_case(pat))
    })
}

fn matches_receiver(receiver: Option<&str>, allowed: &[String]) -> bool {
    if allowed.is_empty() {
        return true;
    }
    match receiver {
        None => allowed.iter().any(|r| r.is_empty()),
        Some(recv) => allowed.iter().any(|pat| {
            !pat.is_empty()
                && (recv.eq_ignore_ascii_case(pat)
                    || recv
                        .rsplit_once('.')
                        .is_some_and(|(_, tail)| tail.eq_ignore_ascii_case(pat)))
        }),
    }
}

fn infer_http_method_from_attr(
    attr: &AttrFact,
    method_map: &[crate::primitives::MethodMapping],
    default_method: Option<&str>,
) -> String {
    let cleaned = attr.name.trim().trim_start_matches('@');
    if let Some(mapped) = method_map
        .iter()
        .find(|m| m.name.eq_ignore_ascii_case(cleaned))
    {
        return mapped.http_method.to_ascii_uppercase();
    }
    if let Some((_, explicit)) = attr
        .named_args
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("method"))
    {
        let verb = strip_matching_quotes(explicit.trim())
            .rsplit('.')
            .next()
            .unwrap_or(explicit)
            .to_ascii_uppercase();
        if is_http_verb(&verb) {
            return verb;
        }
    }
    let tail = cleaned.rsplit('.').next().unwrap_or(cleaned).to_ascii_lowercase();
    for verb in ["get", "post", "put", "patch", "delete", "head", "options"] {
        if tail == verb
            || tail == format!("{verb}mapping")
            || tail == format!("http{verb}")
            || tail.starts_with(&format!("{verb}_"))
        {
            return verb.to_ascii_uppercase();
        }
    }
    default_method
        .map(str::to_ascii_uppercase)
        .unwrap_or_else(|| "ANY".to_owned())
}

fn infer_http_method_from_callee(callee: &str) -> String {
    let lower = callee.trim().to_ascii_lowercase();
    match lower.as_str() {
        "get" | "push" | "replace" | "prefetch" => "GET".to_owned(),
        "post" => "POST".to_owned(),
        "put" => "PUT".to_owned(),
        "patch" => "PATCH".to_owned(),
        "delete" | "del" => "DELETE".to_owned(),
        "head" => "HEAD".to_owned(),
        "options" => "OPTIONS".to_owned(),
        _ => "ANY".to_owned(),
    }
}

fn is_http_verb(s: &str) -> bool {
    matches!(
        s.to_ascii_uppercase().as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" | "ANY"
    )
}

// ============================================================================
// Cross-Tier Contract Linking & Drift Analysis
// ============================================================================

/// Link cross-tier contracts (`Producer <-> Consumer`, `Schema <-> Consumer`,
/// `Schema -> Migration`, and ordered `Migration -> Migration` chains).
#[must_use]
pub fn link_contracts(contracts: &[EmittedContract]) -> Vec<ContractLink> {
    analyze_contracts(contracts).links
}

/// Link cross-tier contracts and collect drift warnings for unmatched producers/consumers.
#[must_use]
pub fn analyze_contracts(contracts: &[EmittedContract]) -> LinkReport {
    let mut links = Vec::new();
    let mut drift_warnings = Vec::new();

    // Canonicalize HTTP & table keys so callers passing raw or emitted contracts both link cleanly.
    let normalized: Vec<(String, EmittedContract)> = contracts
        .iter()
        .map(|c| (canonical_match_key(c), c.clone()))
        .collect();

    let mut matched_indices: BTreeSet<usize> = BTreeSet::new();

    // Separate indices by family.
    let mut http_producers: Vec<usize> = Vec::new();
    let mut http_consumers: Vec<usize> = Vec::new();
    let mut grpc_producers: Vec<usize> = Vec::new();
    let mut grpc_consumers: Vec<usize> = Vec::new();
    let mut table_groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut exact_producers: BTreeMap<(ContractKind, String), Vec<usize>> = BTreeMap::new();
    let mut exact_consumers: BTreeMap<(ContractKind, String), Vec<usize>> = BTreeMap::new();

    for (idx, (key, c)) in normalized.iter().enumerate() {
        match c.contract_type {
            ContractKind::Http => match c.role {
                ContractRole::Producer | ContractRole::Schema => http_producers.push(idx),
                ContractRole::Consumer => http_consumers.push(idx),
                ContractRole::Migration => {}
            },
            ContractKind::Grpc => match c.role {
                ContractRole::Producer | ContractRole::Schema => grpc_producers.push(idx),
                ContractRole::Consumer => grpc_consumers.push(idx),
                ContractRole::Migration => {}
            },
            ContractKind::Table | ContractKind::Migration => {
                table_groups.entry(key.clone()).or_default().push(idx);
            }
            kind => match c.role {
                ContractRole::Producer | ContractRole::Schema => {
                    exact_producers
                        .entry((kind, key.clone()))
                        .or_default()
                        .push(idx);
                }
                ContractRole::Consumer => {
                    exact_consumers
                        .entry((kind, key.clone()))
                        .or_default()
                        .push(idx);
                }
                ContractRole::Migration => {}
            },
        }
    }

    // 1. HTTP normalized route linking (supports `ANY` wildcard method matching, and
    //    concrete client segments -> parameterized producer templates when no exact static
    //    route exists for that path).
    //    Indexed by path: a repository has thousands of routes and thousands of client calls.
    let by_path = |indices: &[usize]| -> BTreeMap<String, Vec<usize>> {
        let mut map: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for &idx in indices {
            if let Some((_, path)) = parse_http_contract_key(&normalized[idx].0) {
                map.entry(path.to_owned()).or_default().push(idx);
            }
        }
        map
    };
    let consumers_by_path = by_path(&http_consumers);
    let producers_by_path = by_path(&http_producers);
    let same_path = |key: &str, map: &BTreeMap<String, Vec<usize>>| -> Vec<usize> {
        parse_http_contract_key(key)
            .and_then(|(_, path)| map.get(path))
            .cloned()
            .unwrap_or_default()
    };
    for &p_idx in &http_producers {
        let (p_key, p_contract) = &normalized[p_idx];
        for c_idx in same_path(p_key, &consumers_by_path) {
            let (c_key, c_contract) = &normalized[c_idx];
            if http_keys_match(p_key, c_key) {
                matched_indices.insert(p_idx);
                matched_indices.insert(c_idx);
                links.push(ContractLink {
                    contract_type: ContractKind::Http,
                    normalized_key: p_key.clone(),
                    link_kind: ContractLinkKind::ProducerToConsumer,
                    from: p_contract.clone(),
                    to: c_contract.clone(),
                });
            }
        }
    }
    // Template fallback for concrete client paths (e.g. `fetch('/things/1')` -> `/things/{p1}`)
    // strictly when no exact static producer serves `c_path`.
    let mut consumer_template_producers: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &c_idx in &http_consumers {
        if matched_indices.contains(&c_idx) {
            continue;
        }
        let (c_key, c_contract) = &normalized[c_idx];
        let Some((c_verb, c_path)) = parse_http_contract_key(c_key) else {
            continue;
        };
        if producers_by_path.contains_key(c_path) {
            continue;
        }
        let tpl_paths = best_matching_http_templates(
            c_path,
            producers_by_path.keys().map(String::as_str),
        );
        if tpl_paths.is_empty() {
            continue;
        }
        let mut tpl_prods = Vec::new();
        for tp in &tpl_paths {
            if let Some(p_list) = producers_by_path.get(tp) {
                for &p_idx in p_list {
                    tpl_prods.push(p_idx);
                    let (p_key, p_contract) = &normalized[p_idx];
                    if let Some((p_verb, _)) = parse_http_contract_key(p_key)
                        && (p_verb == c_verb || p_verb == "ANY" || c_verb == "ANY")
                    {
                        matched_indices.insert(p_idx);
                        matched_indices.insert(c_idx);
                        links.push(ContractLink {
                            contract_type: ContractKind::Http,
                            normalized_key: p_key.clone(),
                            link_kind: ContractLinkKind::ProducerToConsumer,
                            from: p_contract.clone(),
                            to: c_contract.clone(),
                        });
                    }
                }
            }
        }
        if !matched_indices.contains(&c_idx) && !tpl_prods.is_empty() {
            consumer_template_producers.insert(c_idx, tpl_prods);
        }
    }

    // 2. gRPC `Service.Method` linking (supports package-qualified tail match & `*` wildcard).
    for &p_idx in &grpc_producers {
        let (p_key, p_contract) = &normalized[p_idx];
        for &c_idx in &grpc_consumers {
            let (c_key, c_contract) = &normalized[c_idx];
            if grpc_keys_match(p_key, c_key) {
                matched_indices.insert(p_idx);
                matched_indices.insert(c_idx);
                links.push(ContractLink {
                    contract_type: ContractKind::Grpc,
                    normalized_key: p_key.clone(),
                    link_kind: ContractLinkKind::ProducerToConsumer,
                    from: p_contract.clone(),
                    to: c_contract.clone(),
                });
            }
        }
    }

    // 3. SQL Tables + Ordered Migrations linking.
    for (table_key, indices) in &table_groups {
        let mut schemas: Vec<usize> = Vec::new();
        let mut migrations: Vec<usize> = Vec::new();
        let mut consumers: Vec<usize> = Vec::new();

        for &idx in indices {
            match normalized[idx].1.role {
                ContractRole::Schema | ContractRole::Producer => schemas.push(idx),
                ContractRole::Migration => migrations.push(idx),
                ContractRole::Consumer => consumers.push(idx),
            }
        }

        // Order migrations deterministically by (seq_order, file_id, line).
        migrations.sort_by(|&a, &b| {
            let ca = &normalized[a].1;
            let cb = &normalized[b].1;
            ca.seq_order
                .unwrap_or(u32::MAX)
                .cmp(&cb.seq_order.unwrap_or(u32::MAX))
                .then_with(|| ca.file_id.cmp(&cb.file_id))
                .then_with(|| ca.line.cmp(&cb.line))
        });

        // Link Schema <-> Consumer.
        for &s_idx in &schemas {
            for &c_idx in &consumers {
                matched_indices.insert(s_idx);
                matched_indices.insert(c_idx);
                links.push(ContractLink {
                    contract_type: ContractKind::Table,
                    normalized_key: table_key.clone(),
                    link_kind: ContractLinkKind::SchemaToConsumer,
                    from: normalized[s_idx].1.clone(),
                    to: normalized[c_idx].1.clone(),
                });
            }
        }

        // Link Schema -> first/subsequent Migrations, and Migration[i] -> Migration[i+1].
        if !migrations.is_empty() {
            for &s_idx in &schemas {
                for &m_idx in &migrations {
                    matched_indices.insert(s_idx);
                    matched_indices.insert(m_idx);
                    links.push(ContractLink {
                        contract_type: ContractKind::Migration,
                        normalized_key: table_key.clone(),
                        link_kind: ContractLinkKind::SchemaToMigration,
                        from: normalized[s_idx].1.clone(),
                        to: normalized[m_idx].1.clone(),
                    });
                }
            }
            for win in migrations.windows(2) {
                let prev = win[0];
                let next = win[1];
                matched_indices.insert(prev);
                matched_indices.insert(next);
                links.push(ContractLink {
                    contract_type: ContractKind::Migration,
                    normalized_key: table_key.clone(),
                    link_kind: ContractLinkKind::MigrationSequence,
                    from: normalized[prev].1.clone(),
                    to: normalized[next].1.clone(),
                });
            }
            // If consumers exist with migrations only (no separate ORM/Schema contract), link latest migration -> consumer.
            if schemas.is_empty() {
                let anchor = *migrations.last().unwrap_or(&migrations[0]);
                for &c_idx in &consumers {
                    matched_indices.insert(anchor);
                    matched_indices.insert(c_idx);
                    links.push(ContractLink {
                        contract_type: ContractKind::Table,
                        normalized_key: table_key.clone(),
                        link_kind: ContractLinkKind::SchemaToConsumer,
                        from: normalized[anchor].1.clone(),
                        to: normalized[c_idx].1.clone(),
                    });
                }
            }
        }
    }

    // 4. Exact-key linking for Topic, Env, WS, GraphQL, Temporal, OpenApi, DI.
    for ((kind, key), p_list) in &exact_producers {
        if let Some(c_list) = exact_consumers.get(&(*kind, key.clone())) {
            for &p_idx in p_list {
                for &c_idx in c_list {
                    matched_indices.insert(p_idx);
                    matched_indices.insert(c_idx);
                    links.push(ContractLink {
                        contract_type: *kind,
                        normalized_key: key.clone(),
                        link_kind: ContractLinkKind::ProducerToConsumer,
                        from: normalized[p_idx].1.clone(),
                        to: normalized[c_idx].1.clone(),
                    });
                }
            }
        }
    }

    // 5. Drift warnings for unmatched producers and consumers (grouped by kind + key + role).
    let mut unmatched_producers: BTreeMap<(ContractKind, String), Vec<EmittedContract>> =
        BTreeMap::new();
    let mut unmatched_consumers: BTreeMap<(ContractKind, String), Vec<EmittedContract>> =
        BTreeMap::new();

    // An unmatched consumer whose path is served under other methods is a method drift. The
    // producers it names are part of that finding, not separate unmatched producers.
    let mut method_drift: BTreeMap<String, (Vec<EmittedContract>, Vec<usize>)> = BTreeMap::new();
    for &c_idx in &http_consumers {
        if matched_indices.contains(&c_idx) {
            continue;
        }
        let (c_key, c) = &normalized[c_idx];
        let mut producers = same_path(c_key, &producers_by_path);
        if producers.is_empty()
            && let Some(tpl_prods) = consumer_template_producers.get(&c_idx)
        {
            producers.clone_from(tpl_prods);
        }
        if !producers.is_empty() {
            let entry = method_drift.entry(c_key.clone()).or_default();
            entry.0.push(c.clone());
            entry.1 = producers;
        }
    }
    for (key, (consumers, producers)) in method_drift {
        let mut served: Vec<&str> = producers
            .iter()
            .filter_map(|&p| parse_http_contract_key(&normalized[p].0).map(|(m, _)| m))
            .collect();
        served.sort_unstable();
        served.dedup();
        let message = format!(
            "consumer `{key}` calls a path that is served only as {}",
            served.join(", ")
        );
        let mut contracts = consumers;
        contracts.extend(producers.iter().map(|&p| normalized[p].1.clone()));
        drift_warnings.push(DriftWarning {
            kind: DriftKind::MethodDrift,
            contract_type: ContractKind::Http,
            key: key.clone(),
            contracts,
            message,
        });
        matched_indices.extend(producers);
        matched_indices.extend(
            http_consumers
                .iter()
                .copied()
                .filter(|&c| normalized[c].0 == key),
        );
    }

    for (idx, (key, c)) in normalized.iter().enumerate() {
        if matched_indices.contains(&idx) {
            continue;
        }
        match c.role {
            ContractRole::Consumer => {
                unmatched_consumers
                    .entry((c.contract_type, key.clone()))
                    .or_default()
                    .push(c.clone());
            }
            ContractRole::Producer | ContractRole::Schema => {
                unmatched_producers
                    .entry((c.contract_type, key.clone()))
                    .or_default()
                    .push(c.clone());
            }
            ContractRole::Migration => {}
        }
    }

    for ((kind, key), list) in unmatched_consumers {
        drift_warnings.push(DriftWarning {
            kind: DriftKind::UnmatchedConsumer,
            contract_type: kind,
            message: format!("consumer `{key}` has no matching producer/schema"),
            key,
            contracts: list,
        });
    }
    for ((kind, key), list) in unmatched_producers {
        drift_warnings.push(DriftWarning {
            kind: DriftKind::UnmatchedProducer,
            contract_type: kind,
            message: format!("producer `{key}` has no matching consumer"),
            key,
            contracts: list,
        });
    }

    LinkReport {
        links,
        drift_warnings,
    }
}

fn canonical_match_key(contract: &EmittedContract) -> String {
    match contract.contract_type {
        ContractKind::Http => {
            if let Some((method, path)) = parse_http_contract_key(&contract.key) {
                http_contract_key(method, path)
            } else {
                http_contract_key("ANY", &contract.key)
            }
        }
        ContractKind::Table | ContractKind::Migration => {
            if let Some(rest) = contract.key.strip_prefix("table::") {
                table_contract_key(rest)
            } else {
                table_contract_key(&contract.key)
            }
        }
        ContractKind::Env => {
            let raw = contract.key.strip_prefix("env::").unwrap_or(&contract.key);
            if let Ok(sanitized) = EnvKeyOnly::sanitize(
                raw,
                EnvAccessRole::Read,
                contract.file_id,
                contract.line,
            ) {
                env_contract_key(&sanitized)
            } else {
                contract.key.clone()
            }
        }
        _ => contract.key.clone(),
    }
}

/// Remove `ANY` contracts where another rule read the exact method of the same call site.
fn drop_wildcards_with_known_method(contracts: &mut Vec<EmittedContract>) {
    let site = |c: &EmittedContract| {
        let (method, path) = parse_http_contract_key(&c.key)?;
        Some((method == "ANY", (c.file_id, c.line, c.role, path.to_owned())))
    };
    let known: BTreeSet<_> = contracts
        .iter()
        .filter_map(site)
        .filter_map(|(any, at)| (!any).then_some(at))
        .collect();
    contracts.retain(|c| !matches!(site(c), Some((true, at)) if known.contains(&at)));
}

fn http_keys_match(p_key: &str, c_key: &str) -> bool {
    if p_key == c_key {
        return true;
    }
    let Some((pm, pp)) = parse_http_contract_key(p_key) else {
        return false;
    };
    let Some((cm, cp)) = parse_http_contract_key(c_key) else {
        return false;
    };
    pp == cp && (pm == cm || pm == "ANY" || cm == "ANY")
}

fn is_http_placeholder_segment(seg: &str) -> bool {
    seg.starts_with('{') && seg.ends_with('}') && seg.len() >= 3
}

/// Score how specifically a parameterized HTTP producer `template_path` (e.g. `/things/{p1}` or
/// `/things/{param}`) matches a concrete client `concrete_path` (e.g. `/things/1`).
///
/// Returns `Some((literal_segments_matched, is_non_catch_all))` when:
/// - `concrete_path` is not identical to `template_path` and contains no `{unresolved_prefix}`
///   marker,
/// - `template_path` has at least one `{...}` placeholder segment that binds a concrete segment,
/// - every literal segment matches exactly, and at least one literal segment matched (preventing
///   a root `/{slug}` route from greedily swallowing unrelated `/health` paths).
#[must_use]
pub fn http_template_specificity(template_path: &str, concrete_path: &str) -> Option<(usize, bool)> {
    if template_path == concrete_path
        || concrete_path.contains("{unresolved_prefix}")
        || concrete_path.contains("UNRESOLVED_PREFIX")
    {
        return None;
    }
    let t_segs: Vec<&str> = template_path.split('/').filter(|s| !s.is_empty()).collect();
    let c_segs: Vec<&str> = concrete_path.split('/').filter(|s| !s.is_empty()).collect();
    if t_segs.is_empty() || c_segs.is_empty() {
        return None;
    }
    let last_seg = t_segs.last().copied().unwrap_or("");
    let is_optional_catch_all = last_seg.starts_with("{**") && last_seg.ends_with('}');
    let is_required_catch_all =
        !is_optional_catch_all && last_seg.starts_with("{*") && last_seg.ends_with('}');
    let is_catch_all = is_optional_catch_all || is_required_catch_all;
    if is_optional_catch_all {
        if c_segs.len() < t_segs.len().saturating_sub(1) {
            return None;
        }
    } else if is_required_catch_all {
        if c_segs.len() < t_segs.len() {
            return None;
        }
    } else if t_segs.len() != c_segs.len() {
        return None;
    }
    let mut lit_matches = 0usize;
    let mut bound_param = false;
    for (i, &ts) in t_segs.iter().enumerate() {
        if is_catch_all && i + 1 == t_segs.len() {
            bound_param = true;
            break;
        }
        let cs = c_segs[i];
        if is_http_placeholder_segment(ts) {
            if is_http_placeholder_segment(cs) {
                continue;
            }
            bound_param = true;
        } else if ts == cs {
            lit_matches += 1;
        } else {
            return None;
        }
    }
    (bound_param && lit_matches >= 1).then_some((lit_matches, !is_catch_all))
}

/// Find the highest-specificity parameterized producer path(s) matching `concrete_path`.
///
/// Returns an empty vector whenever `producer_paths` already contains an exact match for
/// `concrete_path` (so exact static routes like `/u/me` always win over `/u/{id}`).
#[must_use]
pub fn best_matching_http_templates<'a, I>(concrete_path: &str, producer_paths: I) -> Vec<String>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut best_score: Option<(usize, bool)> = None;
    let mut matches: Vec<String> = Vec::new();
    for pp in producer_paths {
        if pp == concrete_path {
            return Vec::new();
        }
        let Some(score) = http_template_specificity(pp, concrete_path) else {
            continue;
        };
        match best_score {
            None => {
                best_score = Some(score);
                matches.push(pp.to_owned());
            }
            Some(prev) if score > prev => {
                best_score = Some(score);
                matches.clear();
                matches.push(pp.to_owned());
            }
            Some(prev) if score == prev => {
                matches.push(pp.to_owned());
            }
            _ => {}
        }
    }
    matches.sort();
    matches.dedup();
    matches
}

fn grpc_keys_match(p_key: &str, c_key: &str) -> bool {
    if p_key == c_key {
        return true;
    }
    let p_parts: Vec<&str> = p_key.split("::").collect();
    let c_parts: Vec<&str> = c_key.split("::").collect();
    if p_parts.len() != 3 || c_parts.len() != 3 || p_parts[0] != "grpc" || c_parts[0] != "grpc" {
        return false;
    }
    let p_svc = p_parts[1].rsplit('.').next().unwrap_or(p_parts[1]);
    let c_svc = c_parts[1].rsplit('.').next().unwrap_or(c_parts[1]);
    let p_method = p_parts[2];
    let c_method = c_parts[2];
    p_svc.eq_ignore_ascii_case(c_svc)
        && (p_method.eq_ignore_ascii_case(c_method) || p_method == "*" || c_method == "*")
}

// ============================================================================
// High-Level ContractEngine (Declarative Packs + Escape Hatches + Linker)
// ============================================================================

/// Unified contract engine combining built-in & custom `.panograph/frameworks/*.toml` packs,
/// `DependencySet` gating, stateful escape hatches, and cross-tier linking.
pub struct ContractEngine {
    registry: PackRegistry,
    escape_hatches: Vec<Box<dyn CustomFrameworkPack>>,
    repo_prefixes: Vec<String>,
}

impl ContractEngine {
    /// Create an engine pre-loaded with all built-in TOML packs and default stateful escape hatches.
    pub fn with_defaults() -> Result<Self, ContractError> {
        Ok(Self {
            registry: PackRegistry::with_builtins()?,
            escape_hatches: default_escape_hatches(),
            repo_prefixes: Vec::new(),
        })
    }

    /// Create an engine with custom registry and escape hatches.
    #[must_use]
    pub fn new(
        registry: PackRegistry,
        escape_hatches: Vec<Box<dyn CustomFrameworkPack>>,
    ) -> Self {
        Self {
            registry,
            escape_hatches,
            repo_prefixes: Vec::new(),
        }
    }

    /// Scope stateful escape hatches (NestJS global prefix, SQL migration timelines) by nested
    /// repository prefixes in umbrella polyrepo indexes.
    #[must_use]
    pub fn with_repo_prefixes(mut self, prefixes: Vec<String>) -> Self {
        self.repo_prefixes = prefixes;
        self
    }

    /// Update nested repository prefixes in place.
    pub fn set_repo_prefixes(&mut self, prefixes: Vec<String>) {
        self.repo_prefixes = prefixes;
    }

    /// Load custom `.panograph/frameworks/*.toml` packs from a repository root.
    pub fn load_project_packs(&mut self, repo_root: &Path) -> Result<usize, ContractError> {
        self.registry.load_from_repo(repo_root)
    }

    /// Register an additional custom escape hatch.
    pub fn register_escape_hatch(&mut self, pack: Box<dyn CustomFrameworkPack>) {
        self.escape_hatches.push(pack);
    }

    /// Access the underlying [`PackRegistry`].
    #[must_use]
    pub const fn registry(&self) -> &PackRegistry {
        &self.registry
    }

    /// Evaluate all dependency-gated active packs + active escape hatches across `files`,
    /// apply mount rewrites, deduplicate deterministically, and link cross-tier contracts.
    #[must_use]
    pub fn evaluate(&self, files: &[FileFacts], deps: &DependencySet) -> EvaluationResult {
        let active_packs = self.registry.active_packs(deps);
        let mut active_pack_ids: Vec<String> =
            active_packs.iter().map(|p| p.id.clone()).collect();

        // 1. Evaluate active declarative TOML packs in O(active_packs * files).
        let mut contracts: Vec<EmittedContract> = Vec::new();
        for file in files {
            for pack in &active_packs {
                contracts.extend(evaluate_pack_on_file(pack, file));
            }
        }

        // 2. Run active stateful escape hatches (Express mount composition, SQL migration timeline, ...).
        let mut all_rewrites: Vec<ContractKeyRewrite> = Vec::new();
        let mut extra_emitted: Vec<EmittedContract> = Vec::new();
        let mut migration_timelines: Vec<TableMigrationTimeline> = Vec::new();

        for hatch in &self.escape_hatches {
            if !hatch.is_active(deps) {
                continue;
            }
            active_pack_ids.push(hatch.id().to_owned());
            let out = hatch.evaluate_scoped(files, &contracts, &self.repo_prefixes);
            all_rewrites.extend(out.key_rewrites);
            extra_emitted.extend(out.emitted);
            migration_timelines.extend(out.migration_timelines);
        }

        // Apply key rewrites (e.g. Express `/api/v1` mount prefixing).
        // Each contract is rewritten at most once, so a rewritten key never matches again.
        let mut rewrite_map: BTreeMap<(FileId, u32, &str), &ContractKeyRewrite> = BTreeMap::new();
        for rw in &all_rewrites {
            rewrite_map
                .entry((rw.file_id, rw.line, rw.old_key.as_str()))
                .or_insert(rw);
        }
        for c in &mut contracts {
            let rewrite = rewrite_map.get(&(c.file_id, c.line, c.key.as_str())).copied();
            if let Some(rw) = rewrite {
                c.key = rw.new_key.clone();
                c.framework_id = rw.framework_id.clone();
            }
        }
        contracts.extend(extra_emitted);
        drop_wildcards_with_known_method(&mut contracts);

        // 3. Deterministic sort + deduplication.
        contracts.sort_by(|a, b| {
            a.contract_type
                .cmp(&b.contract_type)
                .then_with(|| a.key.cmp(&b.key))
                .then_with(|| a.role.cmp(&b.role))
                .then_with(|| a.seq_order.cmp(&b.seq_order))
                .then_with(|| a.file_id.cmp(&b.file_id))
                .then_with(|| a.line.cmp(&b.line))
        });
        contracts.dedup_by(|a, b| {
            a.file_id == b.file_id
                && a.contract_type == b.contract_type
                && a.key == b.key
                && a.role == b.role
                && a.seq_order == b.seq_order
                && a.line == b.line
        });

        // 4. Cross-tier contract linking & drift warnings.
        let mut report = analyze_contracts(&contracts);

        // Add migration timeline anomaly warnings.
        for tl in &migration_timelines {
            let key = table_contract_key(&tl.table_name);
            if tl.alter_before_create {
                let matching: Vec<EmittedContract> = contracts
                    .iter()
                    .filter(|c| c.key == key && c.contract_type == ContractKind::Migration)
                    .cloned()
                    .collect();
                report.drift_warnings.push(DriftWarning {
                    kind: DriftKind::MigrationWithoutCreateTable,
                    contract_type: ContractKind::Migration,
                    key: key.clone(),
                    contracts: matching,
                    message: format!(
                        "SQL table `{}` has ALTER TABLE before any CREATE TABLE in migration order",
                        tl.table_name
                    ),
                });
            }
            if tl.mutated_after_drop {
                let matching: Vec<EmittedContract> = contracts
                    .iter()
                    .filter(|c| c.key == key && c.contract_type == ContractKind::Migration)
                    .cloned()
                    .collect();
                report.drift_warnings.push(DriftWarning {
                    kind: DriftKind::MigrationAfterDropTable,
                    contract_type: ContractKind::Migration,
                    key: key.clone(),
                    contracts: matching,
                    message: format!(
                        "SQL table `{}` is mutated after DROP TABLE without being recreated",
                        tl.table_name
                    ),
                });
            }
        }

        // Keep timelines deterministically ordered and remove empty ones.
        migration_timelines.retain(|tl| !tl.steps.is_empty());
        migration_timelines.sort_by(|a, b| {
            a.table_name.cmp(&b.table_name).then_with(|| {
                let a_first = a.steps.first().map(|s| (s.seq_order, s.kind));
                let b_first = b.steps.first().map(|s| (s.seq_order, s.kind));
                a_first.cmp(&b_first)
            })
        });
        let _ = MigrationStepKind::CreateTable; // keep import explicit for clippy

        EvaluationResult {
            active_pack_ids,
            contracts,
            links: report.links,
            drift_warnings: report.drift_warnings,
            migration_timelines,
        }
    }
}
