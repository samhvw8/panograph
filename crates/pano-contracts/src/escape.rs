//! Stateful `CustomFrameworkPack` escape-hatch trait and concrete implementations for
//! grammars that exceed declarative TOML rules.
//!
//! Includes full working implementations for:
//! - [`ExpressMountPack`] — multi-level `app.use('/prefix', router)` cross-file & local mount composition
//! - [`SqlMigrationTimelinePack`] — ordered SQL `CREATE TABLE` + `ALTER TABLE` + `DROP TABLE` timelines
//! - [`ElysiaPluginPack`] — Elysia `.use(plugin)` / `prefix` mount composition
//! - [`NextProxyMatcherPack`] — Next.js `middleware.ts` / `proxy.ts` `config.matcher` route consumers
//! - [`CicsPack`], [`CFnPtrPack`], [`LiquidPack`] — stateful mainframe, C callback, and Liquid template packs

use std::collections::{BTreeMap, BTreeSet};

use pano_core::{ContractKind, FileId};
use serde::{Deserialize, Serialize};

use crate::facts::{FileFacts, SchemaFactKind, strip_matching_quotes};
use crate::matcher::{
    EmittedContract, extract_migration_seq, http_contract_key, join_route_path,
    parse_http_contract_key, table_contract_key, topic_contract_key,
};
use crate::primitives::ContractRole;
use crate::toml_pack::DependencySet;

/// Rewrite applied to an already-emitted contract key (e.g., prepending an Express mount prefix).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractKeyRewrite {
    pub file_id: FileId,
    pub line: u32,
    pub old_key: String,
    pub new_key: String,
    pub framework_id: String,
}

/// Kind of SQL DDL operation within an ordered table migration timeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationStepKind {
    CreateTable,
    AlterTable,
    DropTable,
}

/// One ordered DDL step on a single SQL table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationStep {
    pub seq_order: u32,
    pub kind: MigrationStepKind,
    pub file_id: FileId,
    pub rel_path: String,
    pub line: u32,
    pub detail: Option<String>,
}

/// Ordered migration timeline for one SQL table across all migration files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableMigrationTimeline {
    pub table_name: String,
    pub steps: Vec<MigrationStep>,
    /// True if an `ALTER TABLE` appears before any `CREATE TABLE` in the ordered timeline.
    pub alter_before_create: bool,
    /// True if any migration modifies the table after a `DROP TABLE` without recreating it.
    pub mutated_after_drop: bool,
}

/// Result produced by one [`CustomFrameworkPack`] pass over project [`FileFacts`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EscapeHatchOutput {
    /// Additional contracts emitted by the escape hatch.
    pub emitted: Vec<EmittedContract>,
    /// In-place key rewrites applied to existing contracts (e.g., composed mount prefixes).
    pub key_rewrites: Vec<ContractKeyRewrite>,
    /// Ordered SQL migration timelines computed across files.
    pub migration_timelines: Vec<TableMigrationTimeline>,
}

/// Escape-hatch trait for stateful framework grammars that exceed declarative TOML rules.
pub trait CustomFrameworkPack: Send + Sync {
    /// Unique pack identifier.
    fn id(&self) -> &str;

    /// Human-readable display name.
    fn name(&self) -> &str;

    /// Dependency gate determining whether this escape hatch should execute.
    fn is_active(&self, deps: &DependencySet) -> bool;

    /// Run stateful analysis across project [`FileFacts`] and previously emitted contracts.
    fn evaluate(
        &self,
        files: &[FileFacts],
        existing_contracts: &[EmittedContract],
    ) -> EscapeHatchOutput;
}

/// Return the default suite of built-in stateful escape hatches.
#[must_use]
pub fn default_escape_hatches() -> Vec<Box<dyn CustomFrameworkPack>> {
    vec![
        Box::new(ExpressMountPack),
        Box::new(SqlMigrationTimelinePack),
        Box::new(ElysiaPluginPack),
        Box::new(NextProxyMatcherPack),
        Box::new(CicsPack),
        Box::new(CFnPtrPack),
        Box::new(LiquidPack),
    ]
}

// ============================================================================
// 1. ExpressMountPack — Stateful `app.use('/prefix', router)` mount composition
// ============================================================================

/// Composes Express `app.use('/prefix', router)` and nested `router.use('/sub', child)` mounts
/// across imported files and same-file local router variables (with cycle protection).
#[derive(Debug, Default, Clone, Copy)]
pub struct ExpressMountPack;

impl CustomFrameworkPack for ExpressMountPack {
    fn id(&self) -> &str {
        "express-mount"
    }

    fn name(&self) -> &str {
        "Express Mount Prefix Composition"
    }

    fn is_active(&self, deps: &DependencySet) -> bool {
        deps.is_escape_active(self.id(), &["express", "express-promise-router"])
    }

    fn evaluate(
        &self,
        files: &[FileFacts],
        existing_contracts: &[EmittedContract],
    ) -> EscapeHatchOutput {
        let mut out = EscapeHatchOutput::default();
        if files.is_empty() {
            return out;
        }

        // Index files by normalized path and by FileId.
        let mut path_to_id: BTreeMap<String, FileId> = BTreeMap::new();
        let mut id_to_file: BTreeMap<FileId, &FileFacts> = BTreeMap::new();
        for f in files {
            path_to_id.insert(normalize_rel_path(&f.rel_path), f.file_id);
            id_to_file.insert(f.file_id, f);
        }

        // Collect cross-file mount edges: parent_file -> Vec<(prefix, child_file)>
        // and same-file receiver mounts: (file_id, receiver_ident) -> Vec<prefix>
        let mut cross_file_edges: BTreeMap<FileId, Vec<(String, FileId)>> = BTreeMap::new();
        let mut local_receiver_prefixes: BTreeMap<(FileId, String), Vec<String>> = BTreeMap::new();

        for f in files {
            if !is_js_ts_language(&f.language) {
                continue;
            }
            // Skip files explicitly importing Elysia (matching codegraph invariant).
            if f.imports
                .iter()
                .any(|imp| imp.module_path.eq_ignore_ascii_case("elysia"))
            {
                continue;
            }

            // Map local binding name -> resolved target FileId from imports.
            let mut imported_target: BTreeMap<String, FileId> = BTreeMap::new();
            for imp in &f.imports {
                if let Some(target_id) = resolve_relative_js_import(&f.rel_path, &imp.module_path, &path_to_id) {
                    if let Some(alias) = &imp.alias {
                        imported_target.insert(alias.clone(), target_id);
                    }
                    for name in &imp.imported_names {
                        imported_target.insert(name.clone(), target_id);
                    }
                }
            }

            for call in &f.calls {
                if !call.callee.eq_ignore_ascii_case("use") || call.args.len() < 2 {
                    continue;
                }
                let raw_prefix = strip_matching_quotes(call.args[0].trim());
                if !raw_prefix.starts_with('/') {
                    continue;
                }
                for target_arg in &call.args[1..] {
                    let ident = target_arg.trim();
                    if ident.is_empty() {
                        continue;
                    }
                    if let Some(&child_id) = imported_target.get(ident) {
                        cross_file_edges
                            .entry(f.file_id)
                            .or_default()
                            .push((raw_prefix.to_owned(), child_id));
                    } else {
                        // Local same-file sub-router variable (e.g., `const usersRouter = Router()`).
                        local_receiver_prefixes
                            .entry((f.file_id, ident.to_owned()))
                            .or_default()
                            .push(raw_prefix.to_owned());
                    }
                }
            }
        }

        // Compute transitive composed prefixes for every mounted file (cycle-safe, max depth 8).
        let file_prefixes = resolve_transitive_mount_prefixes(&cross_file_edges);

        // Apply cross-file mount prefixes to existing Express producer HTTP contracts.
        for contract in existing_contracts {
            if contract.contract_type != ContractKind::Http
                || contract.role != ContractRole::Producer
            {
                continue;
            }
            let Some((method, raw_path)) = parse_http_contract_key(&contract.key) else {
                continue;
            };

            let mut applied_prefixes: Vec<String> = Vec::new();

            // Check cross-file mounts on this contract's file.
            if let Some(prefixes) = file_prefixes.get(&contract.file_id) {
                applied_prefixes.extend(prefixes.iter().cloned());
            }

            // Check local same-file router mounts matching the call receiver at (file_id, line).
            if let Some(file) = id_to_file.get(&contract.file_id) {
                if let Some(call) = file.calls.iter().find(|c| c.line == contract.line) {
                    if let Some(recv) = &call.receiver {
                        if let Some(local_pfxs) =
                            local_receiver_prefixes.get(&(contract.file_id, recv.clone()))
                        {
                            if applied_prefixes.is_empty() {
                                applied_prefixes.extend(local_pfxs.iter().cloned());
                            } else {
                                let base = std::mem::take(&mut applied_prefixes);
                                for outer in &base {
                                    for inner in local_pfxs {
                                        applied_prefixes.push(join_route_path(outer, inner));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Deduplicate prefixes deterministically.
            applied_prefixes.sort();
            applied_prefixes.dedup();
            if applied_prefixes.is_empty() {
                continue;
            }

            // First prefix rewrites the mounted contract in place; additional prefixes emit
            // extra mounted route contracts (e.g. a router mounted at both /v1 and /v2).
            let mut first = true;
            for prefix in applied_prefixes {
                let composed_path = join_route_path(&prefix, raw_path);
                let new_key = http_contract_key(method, &composed_path);
                if new_key == contract.key {
                    continue;
                }
                if first {
                    out.key_rewrites.push(ContractKeyRewrite {
                        file_id: contract.file_id,
                        line: contract.line,
                        old_key: contract.key.clone(),
                        new_key,
                        framework_id: self.id().to_owned(),
                    });
                    first = false;
                } else {
                    let mut cloned = contract.clone();
                    cloned.key = new_key;
                    cloned.framework_id = self.id().to_owned();
                    out.emitted.push(cloned);
                }
            }
        }

        out
    }
}

fn resolve_transitive_mount_prefixes(
    edges: &BTreeMap<FileId, Vec<(String, FileId)>>,
) -> BTreeMap<FileId, Vec<String>> {
    let mut all_children: BTreeSet<FileId> = BTreeSet::new();
    for targets in edges.values() {
        for (_, child) in targets {
            all_children.insert(*child);
        }
    }

    // Roots are files that mount other files and are not mounted themselves (or all parents if cyclic).
    let mut roots: Vec<FileId> = edges
        .keys()
        .copied()
        .filter(|id| !all_children.contains(id))
        .collect();
    if roots.is_empty() {
        roots = edges.keys().copied().collect();
    }

    let mut result: BTreeMap<FileId, Vec<String>> = BTreeMap::new();
    let mut reached: BTreeSet<FileId> = BTreeSet::new();
    for root in roots {
        reached.insert(root);
        let mut visited = BTreeSet::new();
        visited.insert(root);
        dfs_mounts(root, "", edges, &mut visited, &mut reached, 0, &mut result);
    }
    // Also traverse any disconnected pure-cycle components deterministically.
    for &node in edges.keys() {
        if !reached.contains(&node) {
            reached.insert(node);
            let mut visited = BTreeSet::new();
            visited.insert(node);
            dfs_mounts(node, "", edges, &mut visited, &mut reached, 0, &mut result);
        }
    }

    for prefixes in result.values_mut() {
        prefixes.sort();
        prefixes.dedup();
    }
    result
}

fn dfs_mounts(
    current: FileId,
    acc_prefix: &str,
    edges: &BTreeMap<FileId, Vec<(String, FileId)>>,
    visited: &mut BTreeSet<FileId>,
    reached: &mut BTreeSet<FileId>,
    depth: usize,
    out: &mut BTreeMap<FileId, Vec<String>>,
) {
    if depth >= 8 {
        return;
    }
    let Some(children) = edges.get(&current) else {
        return;
    };
    for (seg, child) in children {
        if !visited.insert(*child) {
            continue;
        }
        reached.insert(*child);
        let next_prefix = if acc_prefix.is_empty() {
            seg.clone()
        } else {
            join_route_path(acc_prefix, seg)
        };
        out.entry(*child).or_default().push(next_prefix.clone());
        dfs_mounts(*child, &next_prefix, edges, visited, reached, depth + 1, out);
        visited.remove(child);
    }
}

// ============================================================================
// 2. SqlMigrationTimelinePack — Ordered SQL CREATE/ALTER/DROP migration timeline
// ============================================================================

/// Builds deterministic ordered migration timelines per SQL table across all migration files
/// (`CREATE TABLE` -> `ALTER TABLE` -> `DROP TABLE`), extracts numeric sequence numbers from
/// filenames or explicit `SchemaFact::seq_order`, and detects out-of-order schema mutations.
#[derive(Debug, Default, Clone, Copy)]
pub struct SqlMigrationTimelinePack;

impl CustomFrameworkPack for SqlMigrationTimelinePack {
    fn id(&self) -> &str {
        "sql-migration-timeline"
    }

    fn name(&self) -> &str {
        "SQL Ordered Migration Timeline"
    }

    fn is_active(&self, _deps: &DependencySet) -> bool {
        true
    }

    fn evaluate(
        &self,
        files: &[FileFacts],
        existing_contracts: &[EmittedContract],
    ) -> EscapeHatchOutput {
        let mut out = EscapeHatchOutput::default();
        let mut by_table: BTreeMap<String, Vec<MigrationStep>> = BTreeMap::new();

        for f in files {
            let file_seq = extract_migration_seq(&f.rel_path);
            for schema in &f.schemas {
                let step_kind = match schema.kind {
                    SchemaFactKind::SqlCreateTable => MigrationStepKind::CreateTable,
                    SchemaFactKind::SqlAlterTable => MigrationStepKind::AlterTable,
                    SchemaFactKind::SqlDropTable => MigrationStepKind::DropTable,
                    _ => continue,
                };
                let table_name = schema.name.trim().to_ascii_lowercase();
                if table_name.is_empty() {
                    continue;
                }
                let seq_order = schema.seq_order.or(file_seq).unwrap_or(0);
                by_table.entry(table_name).or_default().push(MigrationStep {
                    seq_order,
                    kind: step_kind,
                    file_id: f.file_id,
                    rel_path: f.rel_path.clone(),
                    line: schema.line,
                    detail: schema.detail.clone(),
                });
            }
        }

        // Track existing migration keys so we don't duplicate entries emitted by `sql-migrations`.
        let existing_keys: BTreeSet<(FileId, u32, String, ContractRole)> = existing_contracts
            .iter()
            .map(|c| (c.file_id, c.line, c.key.clone(), c.role))
            .collect();

        for (table_name, mut steps) in by_table {
            steps.sort_by(|a, b| {
                a.seq_order
                    .cmp(&b.seq_order)
                    .then_with(|| a.rel_path.cmp(&b.rel_path))
                    .then_with(|| a.line.cmp(&b.line))
            });

            let mut seen_create = false;
            let mut dropped = false;
            let mut alter_before_create = false;
            let mut mutated_after_drop = false;

            let key = table_contract_key(&table_name);
            for step in &steps {
                match step.kind {
                    MigrationStepKind::CreateTable => {
                        seen_create = true;
                        dropped = false;
                    }
                    MigrationStepKind::AlterTable => {
                        if !seen_create {
                            alter_before_create = true;
                        }
                        if dropped {
                            mutated_after_drop = true;
                        }
                    }
                    MigrationStepKind::DropTable => {
                        if dropped {
                            mutated_after_drop = true;
                        }
                        dropped = true;
                    }
                }

                // Ensure every ordered migration step is represented as a Migration contract.
                let role = if step.kind == MigrationStepKind::CreateTable && step.seq_order == 0 {
                    ContractRole::Schema
                } else {
                    ContractRole::Migration
                };
                let ckind = if role == ContractRole::Migration {
                    ContractKind::Migration
                } else {
                    ContractKind::Table
                };
                if !existing_keys.contains(&(step.file_id, step.line, key.clone(), role)) {
                    out.emitted.push(EmittedContract {
                        file_id: step.file_id,
                        contract_type: ckind,
                        key: key.clone(),
                        role,
                        seq_order: if step.seq_order > 0 {
                            Some(step.seq_order)
                        } else {
                            None
                        },
                        line: step.line,
                        symbol_name: step.detail.clone(),
                        framework_id: self.id().to_owned(),
                    });
                }
            }

            out.migration_timelines.push(TableMigrationTimeline {
                table_name,
                steps,
                alter_before_create,
                mutated_after_drop,
            });
        }

        out
    }
}

// ============================================================================
// 3. ElysiaPluginPack — Elysia `.use(plugin)` / `new Elysia({ prefix })`
// ============================================================================

/// Composes Elysia plugin mounts (`new Elysia({ prefix: '/v1' })` + `.use(plugin)`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ElysiaPluginPack;

impl CustomFrameworkPack for ElysiaPluginPack {
    fn id(&self) -> &str {
        "elysia-plugin"
    }

    fn name(&self) -> &str {
        "Elysia Plugin & Prefix Composition"
    }

    fn is_active(&self, deps: &DependencySet) -> bool {
        deps.is_escape_active(self.id(), &["elysia"])
    }

    fn evaluate(
        &self,
        files: &[FileFacts],
        existing_contracts: &[EmittedContract],
    ) -> EscapeHatchOutput {
        let mut out = EscapeHatchOutput::default();
        let mut file_prefixes: BTreeMap<FileId, String> = BTreeMap::new();

        for f in files {
            if !is_js_ts_language(&f.language) {
                continue;
            }
            for call in &f.calls {
                if call.callee.eq_ignore_ascii_case("Elysia") {
                    for arg in &call.args {
                        let cleaned = strip_matching_quotes(arg.trim());
                        if cleaned.starts_with('/') {
                            file_prefixes.insert(f.file_id, cleaned.to_owned());
                        }
                    }
                }
            }
        }

        for contract in existing_contracts {
            if contract.contract_type != ContractKind::Http
                || contract.role != ContractRole::Producer
            {
                continue;
            }
            if let Some(prefix) = file_prefixes.get(&contract.file_id) {
                if let Some((method, raw_path)) = parse_http_contract_key(&contract.key) {
                    let composed = join_route_path(prefix, raw_path);
                    let new_key = http_contract_key(method, &composed);
                    if new_key != contract.key {
                        out.key_rewrites.push(ContractKeyRewrite {
                            file_id: contract.file_id,
                            line: contract.line,
                            old_key: contract.key.clone(),
                            new_key,
                            framework_id: self.id().to_owned(),
                        });
                    }
                }
            }
        }
        out
    }
}

// ============================================================================
// 4. NextProxyMatcherPack — Next.js `middleware.ts` / `proxy.ts` `config.matcher`
// ============================================================================

/// Extracts Next.js `middleware.ts` / `proxy.ts` `config.matcher` route consumer patterns.
#[derive(Debug, Default, Clone, Copy)]
pub struct NextProxyMatcherPack;

impl CustomFrameworkPack for NextProxyMatcherPack {
    fn id(&self) -> &str {
        "next-proxy-matcher"
    }

    fn name(&self) -> &str {
        "Next.js Middleware & Proxy Matcher"
    }

    fn is_active(&self, deps: &DependencySet) -> bool {
        deps.is_escape_active(self.id(), &["next"])
    }

    fn evaluate(
        &self,
        files: &[FileFacts],
        _existing_contracts: &[EmittedContract],
    ) -> EscapeHatchOutput {
        let mut out = EscapeHatchOutput::default();
        for f in files {
            let base = f.rel_path.rsplit('/').next().unwrap_or("");
            let is_proxy_file = matches!(
                base,
                "middleware.ts" | "middleware.js" | "proxy.ts" | "proxy.js"
            );
            if !is_proxy_file {
                continue;
            }
            for lit in &f.literals {
                let raw = strip_matching_quotes(lit.value.trim());
                if !raw.starts_with('/') {
                    continue;
                }
                let cleaned = raw
                    .trim_end_matches("/:path*")
                    .trim_end_matches("/(.*)");
                let route_path = if cleaned.is_empty() { "/" } else { cleaned };
                out.emitted.push(EmittedContract {
                    file_id: f.file_id,
                    contract_type: ContractKind::Http,
                    key: http_contract_key("ANY", route_path),
                    role: ContractRole::Consumer,
                    seq_order: None,
                    line: lit.line,
                    symbol_name: lit.enclosing_symbol.clone(),
                    framework_id: self.id().to_owned(),
                });
            }
        }
        out
    }
}

// ============================================================================
// 5. CicsPack, CFnPtrPack, LiquidPack — Stateful legacy/template escape hatches
// ============================================================================

/// Stateful COBOL/CICS `EXEC CICS LINK PROGRAM(...)` / `XCTL` cross-program contract pack.
#[derive(Debug, Default, Clone, Copy)]
pub struct CicsPack;

impl CustomFrameworkPack for CicsPack {
    fn id(&self) -> &str {
        "cics"
    }

    fn name(&self) -> &str {
        "COBOL CICS LINK/XCTL Program Calls"
    }

    fn is_active(&self, _deps: &DependencySet) -> bool {
        true
    }

    fn evaluate(
        &self,
        files: &[FileFacts],
        _existing_contracts: &[EmittedContract],
    ) -> EscapeHatchOutput {
        let mut out = EscapeHatchOutput::default();
        for f in files {
            if !f.language.eq_ignore_ascii_case("cobol") {
                continue;
            }
            for call in &f.calls {
                if call.callee.eq_ignore_ascii_case("CICS_LINK")
                    || call.callee.eq_ignore_ascii_case("CICS_XCTL")
                {
                    if let Some(program) = call.args.first() {
                        let name = strip_matching_quotes(program.trim());
                        if !name.is_empty() {
                            out.emitted.push(EmittedContract {
                                file_id: f.file_id,
                                contract_type: ContractKind::Topic,
                                key: topic_contract_key(&format!("cics:{name}")),
                                role: ContractRole::Consumer,
                                seq_order: None,
                                line: call.line,
                                symbol_name: call.enclosing_symbol.clone(),
                                framework_id: self.id().to_owned(),
                            });
                        }
                    }
                }
            }
        }
        out
    }
}

/// Stateful C/C++ function-pointer dispatch table pack.
#[derive(Debug, Default, Clone, Copy)]
pub struct CFnPtrPack;

impl CustomFrameworkPack for CFnPtrPack {
    fn id(&self) -> &str {
        "c-fn-ptr"
    }

    fn name(&self) -> &str {
        "C Function Pointer Dispatch Tables"
    }

    fn is_active(&self, _deps: &DependencySet) -> bool {
        true
    }

    fn evaluate(
        &self,
        files: &[FileFacts],
        _existing_contracts: &[EmittedContract],
    ) -> EscapeHatchOutput {
        let mut out = EscapeHatchOutput::default();
        for f in files {
            if !matches!(f.language.as_str(), "c" | "cpp" | "cc" | "h" | "hpp") {
                continue;
            }
            for call in &f.calls {
                if call.callee == "register_callback" || call.callee == "fn_table_bind" {
                    if let Some(slot) = call.args.first() {
                        let slot_name = strip_matching_quotes(slot.trim());
                        if !slot_name.is_empty() {
                            out.emitted.push(EmittedContract {
                                file_id: f.file_id,
                                contract_type: ContractKind::Topic,
                                key: topic_contract_key(&format!("fnptr:{slot_name}")),
                                role: ContractRole::Producer,
                                seq_order: None,
                                line: call.line,
                                symbol_name: call.args.get(1).cloned().or_else(|| call.enclosing_symbol.clone()),
                                framework_id: self.id().to_owned(),
                            });
                        }
                    }
                }
            }
        }
        out
    }
}

/// Stateful Shopify/Jekyll Liquid template `{% render %}` / `{% include %}` pack.
#[derive(Debug, Default, Clone, Copy)]
pub struct LiquidPack;

impl CustomFrameworkPack for LiquidPack {
    fn id(&self) -> &str {
        "liquid"
    }

    fn name(&self) -> &str {
        "Liquid Template Render/Include Links"
    }

    fn is_active(&self, _deps: &DependencySet) -> bool {
        true
    }

    fn evaluate(
        &self,
        files: &[FileFacts],
        _existing_contracts: &[EmittedContract],
    ) -> EscapeHatchOutput {
        let mut out = EscapeHatchOutput::default();
        for f in files {
            if !f.language.eq_ignore_ascii_case("liquid") {
                continue;
            }
            // Any snippet file itself acts as a template producer.
            if let Some(snippet_name) = f
                .rel_path
                .strip_prefix("snippets/")
                .and_then(|s| s.strip_suffix(".liquid"))
            {
                out.emitted.push(EmittedContract {
                    file_id: f.file_id,
                    contract_type: ContractKind::Topic,
                    key: topic_contract_key(&format!("liquid:{snippet_name}")),
                    role: ContractRole::Producer,
                    seq_order: None,
                    line: 1,
                    symbol_name: Some(snippet_name.to_owned()),
                    framework_id: self.id().to_owned(),
                });
            }
            for tag in &f.tags {
                if matches!(tag.tag_name.as_str(), "render" | "include" | "section") {
                    if let Some(target) = tag.attr("name").or_else(|| tag.attrs.first().map(|(_, v)| v.as_str())) {
                        let name = strip_matching_quotes(target.trim());
                        if !name.is_empty() {
                            out.emitted.push(EmittedContract {
                                file_id: f.file_id,
                                contract_type: ContractKind::Topic,
                                key: topic_contract_key(&format!("liquid:{name}")),
                                role: ContractRole::Consumer,
                                seq_order: None,
                                line: tag.line,
                                symbol_name: tag.enclosing_symbol.clone(),
                                framework_id: self.id().to_owned(),
                            });
                        }
                    }
                }
            }
        }
        out
    }
}

// ============================================================================
// Helpers for relative JS/TS path resolution
// ============================================================================

fn is_js_ts_language(lang: &str) -> bool {
    matches!(
        lang.to_ascii_lowercase().as_str(),
        "typescript" | "javascript" | "tsx" | "jsx" | "ts" | "js"
    )
}

fn normalize_rel_path(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in normalized.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn resolve_relative_js_import(
    from_rel_path: &str,
    specifier: &str,
    path_to_id: &BTreeMap<String, FileId>,
) -> Option<FileId> {
    if !specifier.starts_with("./") && !specifier.starts_with("../") {
        return None;
    }
    let parent_dir = match from_rel_path.rfind('/') {
        Some(idx) => &from_rel_path[..idx],
        None => "",
    };
    let raw_joined = if parent_dir.is_empty() {
        specifier.to_owned()
    } else {
        format!("{parent_dir}/{specifier}")
    };
    let base = normalize_rel_path(&raw_joined);
    if let Some(&id) = path_to_id.get(&base) {
        return Some(id);
    }
    // Strip explicit `.js`/`.mjs`/`.cjs` extension common in TypeScript ESM imports.
    let stem = base
        .strip_suffix(".js")
        .or_else(|| base.strip_suffix(".mjs"))
        .or_else(|| base.strip_suffix(".cjs"))
        .unwrap_or(&base);
    for suffix in [
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".mts",
        ".mjs",
        "/index.ts",
        "/index.tsx",
        "/index.js",
        "/index.jsx",
    ] {
        let candidate = format!("{stem}{suffix}");
        if let Some(&id) = path_to_id.get(&candidate) {
            return Some(id);
        }
    }
    None
}
