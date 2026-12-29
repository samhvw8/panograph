//! Stateful `CustomFrameworkPack` escape-hatch trait and concrete implementations for
//! grammars that exceed declarative TOML rules.
//!
//! Includes full working implementations for:
//! - [`RouterMountPack`] — cross-file router prefixes and mounts for every framework, and client base URLs
//! - [`SqlMigrationTimelinePack`] — ordered SQL `CREATE TABLE` + `ALTER TABLE` + `DROP TABLE` timelines
//! - [`NextProxyMatcherPack`] — Next.js `middleware.ts` / `proxy.ts` `config.matcher` route consumers
//! - [`CicsPack`], [`CFnPtrPack`], [`LiquidPack`] — stateful mainframe, C callback, and Liquid template packs

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use pano_core::{ContractKind, FileId};
use serde::{Deserialize, Serialize};

use crate::facts::{
    FileFacts, ImportBinding, RouterMount, SchemaFactKind, strip_matching_quotes,
};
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

    /// Repo-prefix-scoped variant used by umbrella polyrepo indexes so per-repo invariants
    /// (such as NestJS `setGlobalPrefix` and SQL migration timelines) never leak across siblings.
    fn evaluate_scoped(
        &self,
        files: &[FileFacts],
        existing_contracts: &[EmittedContract],
        _repo_prefixes: &[String],
    ) -> EscapeHatchOutput {
        self.evaluate(files, existing_contracts)
    }
}

/// Return the longest matching nested repository prefix for `rel_path`, or `""` for root.
fn repo_scope_for_path<'a>(rel_path: &str, repo_prefixes: &'a [String]) -> &'a str {
    let mut best: &'a str = "";
    for prefix in repo_prefixes {
        let p = prefix.trim_matches('/');
        if p.is_empty() {
            continue;
        }
        if (rel_path == p
            || rel_path
                .strip_prefix(p)
                .is_some_and(|rest| rest.starts_with('/')))
            && p.len() > best.len()
        {
            best = p;
        }
    }
    best
}

/// Return the default suite of built-in stateful escape hatches.
#[must_use]
pub fn default_escape_hatches() -> Vec<Box<dyn CustomFrameworkPack>> {
    vec![
        Box::new(RouterMountPack),
        Box::new(SqlMigrationTimelinePack),
        Box::new(NextProxyMatcherPack),
        Box::new(CicsPack),
        Box::new(CFnPtrPack),
        Box::new(LiquidPack),
    ]
}

// ============================================================================
// 1. RouterMountPack — one router-mount linker for every framework
// ============================================================================

/// Composes router prefixes across files for every framework that mounts one router on another:
/// Express `app.use('/p', router)`, FastAPI `include_router`, Flask `register_blueprint`, Gin and
/// Vapor groups, Axum `.nest`, Elysia `.use(plugin)`, Django `include`.
///
/// The same graph resolves HTTP clients that carry a base URL (`axios.create({ baseURL })`) and
/// are imported by other files.
#[derive(Debug, Default, Clone, Copy)]
pub struct RouterMountPack;

/// A router variable: index of its file and its name. The empty name is the file itself.
type RouterNode = (usize, String);

/// Longest mount chain that is followed.
const MAX_MOUNT_DEPTH: usize = 8;

struct MountGraph<'a> {
    files: &'a [FileFacts],
    /// Files that a module path led to.
    reached: RefCell<BTreeSet<usize>>,
    /// Normalized path of each file.
    paths: Vec<String>,
    path_to_index: BTreeMap<String, usize>,
    /// Module name (file stem, or directory of an index file) -> files.
    modules: BTreeMap<String, Vec<usize>>,
    routers: Vec<BTreeSet<String>>,
    clients: Vec<BTreeSet<String>>,
    own_prefix: BTreeMap<RouterNode, String>,
    own_method: BTreeMap<RouterNode, String>,
    parents: BTreeMap<RouterNode, BTreeSet<(RouterNode, String)>>,
    /// Flask: `register_blueprint(bp, url_prefix=...)` replaces the blueprint's own prefix.
    replaces_own: BTreeSet<RouterNode>,
}

impl<'a> MountGraph<'a> {
    fn new(files: &'a [FileFacts]) -> Self {
        let paths: Vec<String> = files.iter().map(|f| normalize_rel_path(&f.rel_path)).collect();
        let mut path_to_index = BTreeMap::new();
        let mut modules: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (i, path) in paths.iter().enumerate() {
            path_to_index.insert(path.clone(), i);
            if let Some(name) = module_segments(path).last() {
                modules.entry((*name).to_owned()).or_default().push(i);
            }
        }
        Self {
            files,
            reached: RefCell::default(),
            paths,
            path_to_index,
            modules,
            routers: vec![BTreeSet::new(); files.len()],
            clients: vec![BTreeSet::new(); files.len()],
            own_prefix: BTreeMap::new(),
            own_method: BTreeMap::new(),
            parents: BTreeMap::new(),
            replaces_own: BTreeSet::new(),
        }
    }

    /// Record every mount. Mounts inside one file come first, because a cross-file mount of a
    /// whole module attaches only to the routers which that module does not mount itself.
    fn link(&mut self, mounts: &[Vec<RouterMount>]) {
        let mut client_delegations: Vec<(usize, &RouterMount)> = Vec::new();
        for (fi, list) in mounts.iter().enumerate() {
            for m in list {
                if is_own_prefix(m) {
                    let node = (fi, m.target.clone());
                    if m.pack_id == HTTP_CLIENT_PACK_ID {
                        self.clients[fi].insert(m.target.clone());
                        if let Some(dm) = &m.default_method {
                            self.own_method.insert(node.clone(), dm.clone());
                        }
                    } else {
                        self.routers[fi].insert(m.target.clone());
                    }
                    self.own_prefix.insert(node, m.prefix.clone());
                } else if m.pack_id == HTTP_CLIENT_PACK_ID {
                    client_delegations.push((fi, m));
                } else {
                    self.routers[fi].insert(owner_name(m.owner.as_deref(), m.owner_scope.as_deref()));
                }
            }
        }
        // Propagate HTTP client wrapper/base-URL mounts across subclassing (`class Api extends
        // Base`) and exported singleton instances (`export const api = new Api()`).
        for _ in 0..MAX_MOUNT_DEPTH {
            let mut changed = false;
            for &(fi, m) in &client_delegations {
                let owner_key = owner_name(m.owner.as_deref(), m.owner_scope.as_deref());
                if owner_key.is_empty() || self.clients[fi].contains(&owner_key) {
                    continue;
                }
                let is_local =
                    !m.target_is_module && self.binding(fi, head_of(&m.target)).is_none();
                let target_nodes = if is_local && self.clients[fi].contains(&m.target) {
                    vec![(fi, m.target.clone())]
                } else {
                    self.resolve(fi, &m.target, m.target_is_module, &self.clients, 0)
                };
                if let Some(target_node) = target_nodes
                    .into_iter()
                    .find(|(tf, tname)| self.clients[*tf].contains(tname))
                {
                    let base = self
                        .own_prefix
                        .get(&target_node)
                        .map_or("", String::as_str);
                    let combined = join_prefix(base, &m.prefix);
                    if let Some(dm) = m
                        .default_method
                        .as_deref()
                        .or_else(|| self.own_method.get(&target_node).map(String::as_str))
                    {
                        self.own_method
                            .insert((fi, owner_key.clone()), dm.to_owned());
                    }
                    self.clients[fi].insert(owner_key.clone());
                    self.own_prefix.insert((fi, owner_key), combined);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let mut cross_file = Vec::new();
        for (fi, list) in mounts.iter().enumerate() {
            for m in list {
                if is_own_prefix(m) || m.pack_id == HTTP_CLIENT_PACK_ID {
                    continue;
                }
                let owner = (fi, owner_name(m.owner.as_deref(), m.owner_scope.as_deref()));
                let is_local = !m.target_is_module && self.binding(fi, head_of(&m.target)).is_none();
                if is_local && !m.target.contains("::") {
                    let node = (fi, m.target.clone());
                    if m.pack_id == FLASK_PACK_ID {
                        self.replaces_own.insert(node.clone());
                    }
                    self.add_edge(owner, node, &m.prefix);
                } else {
                    cross_file.push((fi, owner, m));
                }
            }
        }
        let resolved: Vec<_> = cross_file
            .into_iter()
            .flat_map(|(fi, owner, m)| {
                self.resolve(fi, &m.target, m.target_is_module, &self.routers, 0)
                    .into_iter()
                    .map(move |node| (owner.clone(), node, m))
            })
            .map(|(owner, node, m)| (owner, node, m.prefix.clone(), m.pack_id == FLASK_PACK_ID))
            .collect();
        for (owner, node, prefix, replaces_own) in resolved {
            if replaces_own {
                self.replaces_own.insert(node.clone());
            }
            self.add_edge(owner, node, &prefix);
        }
    }

    fn add_edge(&mut self, owner: RouterNode, target: RouterNode, prefix: &str) {
        if owner != target {
            self.parents
                .entry(target)
                .or_default()
                .insert((owner, prefix.to_owned()));
        }
    }

    /// A router built in a function is mounted through that function:
    /// `fn users() -> Router { let r = Router::new(); r }` with `.nest("/users", users())`.
    fn link_scope(&mut self, fi: usize, owner: Option<&str>, scope: Option<&str>) {
        if let (Some(owner), Some(scope)) = (owner, scope)
            && owner != scope
        {
            let node = (fi, owner.to_owned());
            let function = (fi, scope.to_owned());
            let function_is_mounted =
                self.parents.contains_key(&function) || self.own_prefix.contains_key(&function);
            if !self.parents.contains_key(&node) && function_is_mounted {
                self.add_edge(function, node, "");
            }
        }
    }

    fn binding(&self, fi: usize, local: &str) -> Option<ImportBinding> {
        binding_of(&self.files[fi], local)
    }

    /// Mounts of every file, with the constants in their prefixes replaced by the paths they hold.
    fn stated_mounts(&self) -> Vec<Vec<RouterMount>> {
        let resolve = |fi: usize, m: &mut RouterMount| {
            let Some(symbol) = m.prefix_symbol.take() else {
                return true;
            };
            let path = match self.constant(fi, &symbol, 0) {
                Some(path) => path,
                None if m.pack_id == HTTP_CLIENT_PACK_ID => UNRESOLVED_PREFIX.to_owned(),
                None if keeps_unresolved_prefix(&m.pack_id) => UNRESOLVED_PREFIX.to_owned(),
                None => return false,
            };
            m.prefix = join_prefix(&m.prefix, &path);
            true
        };
        self.files
            .iter()
            .enumerate()
            .map(|(fi, f)| {
                let mut list = mounts_of(f);
                list.retain_mut(|m| resolve(fi, m));
                list
            })
            .collect()
    }

    /// Router (or client) nodes that `target`, as written in file `fi`, refers to.
    fn resolve(
        &self,
        fi: usize,
        target: &str,
        is_module: bool,
        known: &[BTreeSet<String>],
        hops: usize,
    ) -> Vec<RouterNode> {
        if is_module {
            return self
                .module_file(fi, target)
                .map(|m| self.exported(m, None, known, hops))
                .unwrap_or_default();
        }
        let head = head_of(target);
        let tail = target[head.len()..].trim_start_matches(['.', ':']);
        if let Some(b) = self.binding(fi, head) {
            // `from app.routers import orders` may name a module: try `app/routers/orders` first.
            if let Some(name) = &b.exported
                && let Some(m) = self.module_file(fi, &join_module(&b.module, name))
            {
                return self.exported(m, (!tail.is_empty()).then_some(tail), known, hops);
            }
            let name = if tail.is_empty() {
                b.exported.as_deref()
            } else {
                Some(tail)
            };
            if let Some(m) = self.module_file(fi, &b.module) {
                return self.exported(m, name, known, hops);
            }
            // External package binding (e.g. `import axios from 'axios'`): match a same-file
            // or cross-file singleton client mount (`axios.defaults.baseURL = ...`) bound to
            // the same external module.
            if known[fi].contains(target) {
                return vec![(fi, target.to_owned())];
            }
            let mut external = Vec::new();
            for (other_fi, other_known) in known.iter().enumerate() {
                if other_known.contains(target)
                    && self
                        .binding(other_fi, head)
                        .is_some_and(|ob| ob.module == b.module)
                {
                    self.reached.borrow_mut().insert(other_fi);
                    external.push((other_fi, target.to_owned()));
                }
            }
            return external;
        }
        if let Some((module, name)) = target.rsplit_once("::") {
            return self
                .module_file(fi, module)
                .map(|m| self.exported(m, Some(name), known, hops))
                .unwrap_or_default();
        }
        vec![(fi, target.to_owned())]
    }

    /// The node exported as `name`, or every top-level node of the module when the import does
    /// not say which one it is (default export, `include('app.urls')`).
    fn exported(
        &self,
        m: usize,
        name: Option<&str>,
        known: &[BTreeSet<String>],
        hops: usize,
    ) -> Vec<RouterNode> {
        if let Some(name) = name {
            if known[m].contains(name) {
                return vec![(m, name.to_owned())];
            }
            // A package file that only passes on the router of another module.
            if hops < MAX_MOUNT_DEPTH && self.binding(m, head_of(name)).is_some() {
                return self.resolve(m, name, false, known, hops + 1);
            }
            if !matches!(name, "default" | "*") && std::ptr::eq(known.as_ptr(), self.clients.as_ptr()) {
                return Vec::new();
            }
        }
        known[m]
            .iter()
            .map(|n| (m, n.clone()))
            .filter(|node| {
                !self
                    .parents
                    .get(node)
                    .is_some_and(|ps| ps.iter().any(|((file, _), _)| *file == m))
            })
            .collect()
    }

    /// Path held by the constant that file `fi` calls `name`: its own, or one it imports by name
    /// (`from config import API_PREFIX`), default export, object member (`URLS.base`), namespace
    /// (`config.API_PREFIX`), or wildcard re-export (`export * from './sub'`).
    fn constant(&self, fi: usize, name: &str, hops: usize) -> Option<String> {
        if let Some(value) = self.files[fi]
            .string_constants
            .get(name)
            .or_else(|| self.files[fi].url_defs.get(name))
        {
            return Some(value.clone());
        }
        if hops >= MAX_MOUNT_DEPTH {
            return None;
        }
        let head = head_of(name);
        if let Some(binding) = self.binding(fi, head) {
            if name.len() == head.len() {
                if let Some(module) = self.module_file(fi, &binding.module) {
                    let target = binding.exported.as_deref().unwrap_or("default");
                    if let Some(val) = self.constant(module, target, hops + 1) {
                        return Some(val);
                    }
                }
            } else {
                let tail = &name[head.len() + 1..];
                if let Some(module) = self.module_file(fi, &binding.module) {
                    if let Some(exported) = &binding.exported
                        && let Some(val) =
                            self.constant(module, &format!("{exported}.{tail}"), hops + 1)
                    {
                        return Some(val);
                    }
                    if binding.exported.is_none() {
                        if let Some(val) = self.constant(module, tail, hops + 1) {
                            return Some(val);
                        }
                        if let Some(val) =
                            self.constant(module, &format!("default.{tail}"), hops + 1)
                        {
                            return Some(val);
                        }
                    }
                }
                let sub_mod = match &binding.exported {
                    Some(sub) => join_module(&binding.module, sub),
                    None => binding.module,
                };
                if let Some(module) = self.module_file(fi, &sub_mod)
                    && let Some(val) = self.constant(module, tail, hops + 1)
                {
                    return Some(val);
                }
            }
        }
        // Chase wildcard re-exports (`export * from './sub'` and Python `from mod import *`).
        for b in wildcard_reexports(&self.files[fi]) {
            if let Some(module) = self.module_file(fi, &b.module)
                && let Some(val) = self.constant(module, name, hops + 1)
            {
                return Some(val);
            }
        }
        None
    }

    fn module_file(&self, fi: usize, module: &str) -> Option<usize> {
        let found = self.find_module(fi, module);
        self.reached.borrow_mut().extend(found);
        found
    }

    fn find_module(&self, fi: usize, module: &str) -> Option<usize> {
        let from = &self.paths[fi];
        if is_js_ts_language(&self.files[fi].language) {
            if let Some(i) = resolve_relative_js_import(from, module, &self.path_to_index) {
                return Some(i);
            }
            let aliased = module.strip_prefix("@/").or_else(|| module.strip_prefix("~/"))?;
            return self.nearest_module(fi, &aliased.split('/').collect::<Vec<_>>());
        }
        let dots = module.bytes().take_while(|b| *b == b'.').count();
        if dots > 0 {
            // Python relative import: one dot is the package of the importing file.
            let mut base: Vec<&str> = from.split('/').collect();
            base.truncate(base.len().saturating_sub(dots));
            base.extend(module[dots..].split('.').filter(|s| !s.is_empty()));
            return self
                .nearest_module(fi, &base)
                .filter(|&i| module_segments(&self.paths[i]) == base);
        }
        let segments: Vec<&str> = module
            .split(['.', ':', '/'])
            .filter(|s| !matches!(*s, "" | "crate" | "self" | "super"))
            .collect();
        self.nearest_module(fi, &segments)
    }

    /// The file whose module path ends with `segments` and is closest to file `fi`.
    fn nearest_module(&self, fi: usize, segments: &[&str]) -> Option<usize> {
        let from: Vec<&str> = self.paths[fi].split('/').collect();
        let shared = |i: usize| {
            self.paths[i]
                .split('/')
                .zip(&from)
                .take_while(|(a, b)| a == *b)
                .count()
        };
        self.modules
            .get(*segments.last()?)?
            .iter()
            .copied()
            .filter(|&i| i != fi && module_segments(&self.paths[i]).ends_with(segments))
            .max_by(|&a, &b| {
                (shared(a), std::cmp::Reverse(self.paths[a].len()), std::cmp::Reverse(&self.paths[a]))
                    .cmp(&(shared(b), std::cmp::Reverse(self.paths[b].len()), std::cmp::Reverse(&self.paths[b])))
            })
    }

    /// Every full prefix under which `node` is reachable. A router that nothing mounts has
    /// exactly its own prefix.
    fn prefixes(&self, node: &RouterNode, trail: &mut Vec<RouterNode>) -> Vec<String> {
        let own = self.own_prefix.get(node).map_or("", String::as_str);
        let mut out = Vec::new();
        if trail.len() < MAX_MOUNT_DEPTH {
            trail.push(node.clone());
            for (parent, prefix) in self.parents.get(node).into_iter().flatten() {
                if trail.contains(parent) {
                    continue;
                }
                let own = if self.replaces_own.contains(node) && !prefix.is_empty() { "" } else { own };
                for base in self.prefixes(parent, trail) {
                    out.push(join_prefix(&join_prefix(&base, prefix), own));
                }
            }
            trail.pop();
        }
        if out.is_empty() {
            out.push(own.to_owned());
        }
        out.sort();
        out.dedup();
        out
    }
}

/// Id of the built-in pack whose mounts declare HTTP clients, not routers.
pub(crate) const HTTP_CLIENT_PACK_ID: &str = "http-clients";

const FLASK_PACK_ID: &str = "flask";
const NEST_PACK_ID: &str = "nestjs";

/// Packs whose router prefix is a keyword argument, so that an expression there is a prefix for
/// sure. An expression in front of an Express router can also be a middleware.
const KEYWORD_PREFIX_PACK_IDS: &[&str] = &["fastapi", FLASK_PACK_ID];

/// Stands for a prefix that is known to exist but not what it is (`prefix=os.environ["P"]`).
/// Dropping it would state a path that the server does not serve.
pub const UNRESOLVED_PREFIX: &str = "/{unresolved_prefix}";

/// True when a mount of this pack keeps [`UNRESOLVED_PREFIX`] for a prefix it cannot read.
#[must_use]
pub fn keeps_unresolved_prefix(pack_id: &str) -> bool {
    KEYWORD_PREFIX_PACK_IDS.contains(&pack_id)
}

/// Target of a mount that applies to every router of its framework (`setGlobalPrefix`).
pub const GLOBAL_MOUNT_TARGET: &str = "*";

/// Variable names that hold an HTTP client by convention (`api`, `apiClient`, `http`).
fn is_client_name(name: &str) -> bool {
    let last = name.rsplit('.').next().unwrap_or(name).to_ascii_lowercase();
    ["api", "client", "http", "axios", "request", "fetcher"]
        .iter()
        .any(|suffix| last.ends_with(suffix))
}

fn owner_name(owner: Option<&str>, scope: Option<&str>) -> String {
    owner.or(scope).unwrap_or("").to_owned()
}

fn head_of(target: &str) -> &str {
    target.split(['.', ':']).next().unwrap_or(target)
}

fn join_module(module: &str, name: &str) -> String {
    if module.contains("::") || module == "crate" {
        format!("{module}::{name}")
    } else if module.contains('/') {
        format!("{module}/{name}")
    } else if module.ends_with('.') {
        format!("{module}{name}")
    } else {
        format!("{module}.{name}")
    }
}

/// Path segments of the module a file defines: `app/users/__init__.py` is `[app, users]`.
fn module_segments(path: &str) -> Vec<&str> {
    let mut segments: Vec<&str> = path.split('/').collect();
    if let Some(last) = segments.pop() {
        let stem = last.rsplit_once('.').map_or(last, |(s, _)| s);
        if segments.is_empty() || !matches!(stem, "index" | "mod" | "__init__") {
            segments.push(stem);
        }
    }
    segments
}

fn join_prefix(a: &str, b: &str) -> String {
    match (a.is_empty(), b.is_empty()) {
        (true, _) => b.to_owned(),
        (_, true) => a.to_owned(),
        _ => join_route_path(a, b),
    }
}

/// Prefix argument of a mount call as (path, constant that holds it). `None` when the text is
/// neither a path nor a name (`get_prefix()`): the prefix is unknown, and its text is not a path.
fn stated_prefix(raw: &str) -> Option<(String, Option<String>)> {
    let raw = raw.trim();
    let text = strip_matching_quotes(raw);
    if text.len() < raw.len() || raw.is_empty() || raw.starts_with('/') {
        return Some((text.to_owned(), None));
    }
    if raw == "None" {
        return Some((String::new(), None));
    }
    let is_name = raw.split('.').all(|part| {
        part.starts_with(|c: char| c.is_alphabetic() || c == '_' || c == '$')
            && part.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '$'))
    });
    is_name.then(|| (String::new(), Some(raw.to_owned())))
}

/// Mounts stated by plain call facts, for files whose facts hold no `ts_query` output.
fn mounts_from_calls(file: &FileFacts) -> Vec<RouterMount> {
    let is_js = is_js_ts_language(&file.language);
    let is_elysia = file
        .imports
        .iter()
        .any(|i| i.module_path.eq_ignore_ascii_case("elysia"));
    let mut out = Vec::new();
    for call in &file.calls {
        let mut push = |owner: Option<&str>, target: &str, prefix: &str| {
            let pack_id = match call.callee.as_str() {
                "register_blueprint" | "Blueprint" => FLASK_PACK_ID,
                "include_router" | "APIRouter" => "fastapi",
                _ => "",
            };
            let (prefix, prefix_symbol) = match stated_prefix(prefix) {
                Some(stated) => stated,
                None if keeps_unresolved_prefix(pack_id) => (UNRESOLVED_PREFIX.to_owned(), None),
                None => return,
            };
            out.push(RouterMount {
                pack_id: pack_id.to_owned(),
                rule_id: String::new(),
                owner: owner.map(str::to_owned),
                owner_scope: None,
                target: target.trim().trim_end_matches("()").to_owned(),
                target_is_module: false,
                prefix,
                prefix_symbol,
                default_method: None,
                line: call.line,
            });
        };
        let named = |names: &[&str]| {
            call.args.iter().find_map(|a| {
                let (k, v) = a.split_once('=')?;
                names.contains(&k.trim()).then(|| v.trim())
            })
        };
        let receiver = Some(call.receiver.as_deref().unwrap_or(""));
        match call.callee.as_str() {
            "use" if is_js && is_elysia => {
                if let Some(plugin) = call.args.first() {
                    push(receiver, plugin, "");
                }
            }
            "use" if is_js && call.args.len() >= 2 => {
                // A first argument that is no path is middleware or a constant. Only a constant
                // resolves to a path; the mount of a middleware is dropped with its symbol.
                for target in &call.args[1..] {
                    push(receiver, target, call.args[0].trim());
                }
            }
            "Elysia" if is_js => {
                let var = call.assigned_to.as_deref().unwrap_or("");
                for arg in &call.args {
                    let prefix = strip_matching_quotes(arg.trim());
                    if prefix.starts_with('/') {
                        push(None, var, prefix);
                    }
                }
            }
            "include_router" | "register_blueprint" => {
                if let Some(router) = call.args.first() {
                    let prefix = named(&["prefix", "url_prefix"]).unwrap_or_default();
                    push(receiver, router, prefix);
                }
            }
            "APIRouter" | "Blueprint" => {
                let var = call.assigned_to.as_ref().or(call.enclosing_symbol.as_ref());
                if let (Some(var), Some(prefix)) = (var, named(&["prefix", "url_prefix"])) {
                    push(None, var, prefix);
                }
            }
            _ => {}
        }
    }
    out
}

/// Mounts of one file as written.
fn mounts_of(file: &FileFacts) -> Vec<RouterMount> {
    if file.mounts.is_empty() && file.routes.is_empty() && file.client_calls.is_empty() {
        mounts_from_calls(file)
    } else {
        file.mounts.clone()
    }
}

/// True for the prefix or base URL that a router or client states about itself.
fn is_own_prefix(m: &RouterMount) -> bool {
    m.owner.is_none() && m.owner_scope.is_none() && !m.target_is_module
}

fn wildcard_reexports(file: &FileFacts) -> Vec<ImportBinding> {
    let mut out: Vec<ImportBinding> = file
        .reexports
        .iter()
        .filter(|r| r.imported == "*" && r.exported == "*")
        .filter_map(|r| {
            Some(ImportBinding {
                local: "*".to_owned(),
                module: r.module.clone()?,
                exported: None,
                scope_lines: None,
                scope_span: None,
            })
        })
        .collect();
    for b in file.import_bindings.iter().filter(|b| b.local == "*") {
        if !out.iter().any(|e| e.module == b.module) {
            out.push(b.clone());
        }
    }
    if out.is_empty() {
        for imp in &file.imports {
            if imp.imported_names.iter().any(|n| n == "*") {
                out.push(ImportBinding {
                    local: "*".to_owned(),
                    module: imp.module_path.clone(),
                    exported: None,
                    scope_lines: None,
                    scope_span: None,
                });
            }
        }
    }
    out
}

fn binding_of(file: &FileFacts, local: &str) -> Option<ImportBinding> {
    if let Some(b) = file.import_bindings.iter().find(|b| b.local == local) {
        return Some(b.clone());
    }
    if let Some(r) = file
        .reexports
        .iter()
        .find(|r| r.exported == local && r.module.is_some())
        && let Some(module) = r.module.clone()
    {
        return Some(ImportBinding {
            local: r.exported.clone(),
            module,
            exported: (r.imported != "default").then(|| r.imported.clone()),
            scope_lines: None,
            scope_span: None,
        });
    }
    if !file.import_bindings.is_empty() || !file.reexports.is_empty() {
        return None;
    }
    file.imports.iter().find_map(|imp| {
        let exported = imp.imported_names.iter().find(|n| *n == local);
        (exported.is_some() || imp.alias.as_deref() == Some(local)).then(|| ImportBinding {
            local: local.to_owned(),
            module: imp.module_path.clone(),
            exported: exported.cloned(),
            scope_lines: None,
            scope_span: None,
        })
    })
}

/// What one file contributes to the routes and client calls of other files, and what it takes
/// from them. An incremental run derives from it which unchanged files it has to read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutingProfile {
    /// Mounts that change paths outside this file, with the imports they use. Lines are 0.
    pub mounts: Vec<RouterMount>,
    pub mount_imports: Vec<ImportBinding>,
    /// Base URLs of the HTTP clients declared here. Lines are 0.
    pub clients: Vec<RouterMount>,
    /// True when a mount applies to every router of its framework (`setGlobalPrefix`).
    pub is_global: bool,
    /// True when the file calls an HTTP client through a variable.
    pub calls_client: bool,
    /// Every segment of the module paths that lead out of this file.
    pub modules: BTreeSet<String>,
    /// Names that are looked up in those modules.
    pub names: BTreeSet<String>,
}

impl RoutingProfile {
    #[must_use]
    pub fn of(file: &FileFacts) -> Self {
        let mut out = Self::default();
        let mut stated = mounts_of(file);
        for m in &mut stated {
            m.line = 0;
        }
        let external_client_default = stated.iter().any(|m| {
            m.pack_id == HTTP_CLIENT_PACK_ID
                && is_own_prefix(m)
                && binding_of(file, head_of(&m.target)).is_some()
        });
        out.is_global = stated.iter().any(|m| m.target == GLOBAL_MOUNT_TARGET)
            || external_client_default;
        let mounts_others = out.is_global || stated.iter().any(|m| !is_own_prefix(m));
        for m in &stated {
            let target = (!is_own_prefix(m)).then_some(m.target.as_str());
            if m.target_is_module {
                out.add_module(file, &m.target);
            }
            for name in target.into_iter().chain(m.prefix_symbol.as_deref()) {
                let binding = out.add_name(file, name);
                if mounts_others {
                    out.mount_imports.extend(binding);
                }
            }
        }
        for call in &file.client_calls {
            if let Some(receiver) = call.receiver.as_deref() {
                out.calls_client = true;
                out.add_name(file, receiver);
            }
            if let Some(sym) = call.prefix_symbol.as_deref() {
                out.calls_client = true;
                out.add_name(file, sym);
            }
        }
        for b in wildcard_reexports(file) {
            out.add_module(file, &b.module);
        }
        out.clients = stated.iter().filter(|m| m.pack_id == HTTP_CLIENT_PACK_ID).cloned().collect();
        if mounts_others {
            out.mounts = stated;
        }
        out
    }

    /// Imports of `file` that other files can look up here because they ask for one of `names`.
    /// The profile then also covers what those imports lead to.
    pub fn pass_on(&mut self, file: &FileFacts, names: &BTreeSet<String>) -> Vec<ImportBinding> {
        let mut out: Vec<ImportBinding> =
            names.iter().filter_map(|name| self.add_name(file, name)).collect();
        if !names.is_empty() {
            for b in wildcard_reexports(file) {
                self.add_module(file, &b.module);
                self.names.extend(names.iter().cloned());
                out.push(b);
            }
        }
        out
    }

    /// Record that `name`, as written in `file`, can lead to another module.
    fn add_name(&mut self, file: &FileFacts, name: &str) -> Option<ImportBinding> {
        let head = head_of(name);
        let tail = name[head.len()..].trim_start_matches(['.', ':']);
        let Some(binding) = binding_of(file, head) else {
            if let Some((module, item)) = name.rsplit_once("::") {
                self.add_module(file, module);
                self.names.insert(item.to_owned());
            }
            return None;
        };
        self.add_module(file, &binding.module);
        for found in binding.exported.iter().map(String::as_str).chain([head_of(tail)]) {
            if !found.is_empty() {
                // `from app.routers import orders` may name a module or a variable.
                self.modules.extend(module_words(found));
                self.names.insert(found.to_owned());
            }
        }
        Some(binding)
    }

    fn add_module(&mut self, file: &FileFacts, module: &str) {
        self.modules.extend(module_words(module));
        // `.` and `./index` name the directory of the importing file or one above it.
        let directory = file.rel_path.rsplit_once('/').map_or("", |(dir, _)| dir);
        self.modules.extend(directory.split('/').map(str::to_owned));
    }
}

fn module_words(module: &str) -> impl Iterator<Item = String> + '_ {
    module.split(['.', '/', ':']).filter(|s| !s.is_empty()).map(str::to_owned)
}

/// The word that every module path to the file `path` contains: a file is a possible target of a
/// [`RoutingProfile`] only when this word is one of its `modules`.
#[must_use]
pub fn module_word(path: &str) -> &str {
    let last = module_segments(path).pop().unwrap_or("");
    last.rsplit('.').next().unwrap_or(last)
}

/// Files that the mounts, prefix constants and client calls of `files` lead to.
#[must_use]
pub fn routing_targets(files: &[FileFacts]) -> BTreeSet<FileId> {
    let mut graph = MountGraph::new(files);
    let mounts = graph.stated_mounts();
    graph.link(&mounts);
    for (fi, file) in files.iter().enumerate() {
        for call in &file.client_calls {
            if let Some(receiver) = call.receiver.as_deref() {
                graph.resolve(fi, receiver, false, &graph.clients, 0);
            }
            if let Some(sym) = call.prefix_symbol.as_deref() {
                let _ = graph.constant(fi, sym, 0);
            }
        }
    }
    let reached = graph.reached.borrow();
    reached.iter().map(|&i| files[i].file_id).collect()
}

/// Router variable that a contract was registered on, from the fact it came from.
fn contract_owner(file: &FileFacts, c: &EmittedContract) -> (Option<String>, Option<String>) {
    if let Some(r) = file
        .routes
        .iter()
        .find(|r| r.line == c.line && http_contract_key(&r.method, &r.path) == c.key)
    {
        return (r.owner.clone(), r.owner_scope.clone());
    }
    let from_call = file
        .calls
        .iter()
        .filter(|call| call.line == c.line)
        .find_map(|call| call.receiver.clone());
    let from_attr = || {
        file.attrs
            .iter()
            .filter(|a| a.line == c.line)
            .find_map(|a| a.name.rsplit_once('.').map(|(owner, _)| owner.to_owned()))
    };
    (from_call.or_else(from_attr), None)
}

impl CustomFrameworkPack for RouterMountPack {
    fn id(&self) -> &str {
        "router-mount"
    }

    fn name(&self) -> &str {
        "Router Mount & Client Base URL Composition"
    }

    fn is_active(&self, _deps: &DependencySet) -> bool {
        true
    }

    fn evaluate(
        &self,
        files: &[FileFacts],
        existing_contracts: &[EmittedContract],
    ) -> EscapeHatchOutput {
        self.evaluate_scoped(files, existing_contracts, &[])
    }

    fn evaluate_scoped(
        &self,
        files: &[FileFacts],
        existing_contracts: &[EmittedContract],
        repo_prefixes: &[String],
    ) -> EscapeHatchOutput {
        let mut out = EscapeHatchOutput::default();
        let mut graph = MountGraph::new(files);
        let mounts = graph.stated_mounts();
        if mounts.iter().all(Vec::is_empty) && files.iter().all(|f| f.client_calls.is_empty()) {
            return out;
        }

        let index_of: BTreeMap<FileId, usize> =
            files.iter().enumerate().map(|(i, f)| (f.file_id, i)).collect();
        let mut producers = Vec::new();
        for c in existing_contracts {
            if c.contract_type != ContractKind::Http || c.role != ContractRole::Producer {
                continue;
            }
            if let Some(&fi) = index_of.get(&c.file_id) {
                let (owner, scope) = contract_owner(&files[fi], c);
                graph.routers[fi].insert(owner_name(owner.as_deref(), scope.as_deref()));
                producers.push((fi, c, owner, scope));
            }
        }
        graph.link(&mounts);
        for (fi, _, owner, scope) in &producers {
            graph.link_scope(*fi, owner.as_deref(), scope.as_deref());
        }
        for (fi, list) in mounts.iter().enumerate() {
            for m in list {
                graph.link_scope(fi, m.owner.as_deref(), m.owner_scope.as_deref());
            }
        }

        let mut compose = |contract: &EmittedContract, prefixes: Vec<String>| {
            let Some((method, raw_path)) = parse_http_contract_key(&contract.key) else {
                return;
            };
            // The first prefix rewrites the contract in place. A router mounted more than once
            // (`/v1` and `/v2`) adds one contract per further prefix.
            for (n, prefix) in prefixes.iter().enumerate() {
                let new_key = if prefix.is_empty() {
                    contract.key.clone()
                } else {
                    http_contract_key(method, &join_route_path(prefix, raw_path))
                };
                if n == 0 {
                    if new_key != contract.key {
                        out.key_rewrites.push(ContractKeyRewrite {
                            file_id: contract.file_id,
                            line: contract.line,
                            old_key: contract.key.clone(),
                            new_key,
                            framework_id: contract.framework_id.clone(),
                        });
                    }
                } else {
                    out.emitted.push(EmittedContract {
                        key: new_key,
                        ..contract.clone()
                    });
                }
            }
        };

        // Two applications of one repository may set different global prefixes; then neither is
        // known to apply. Scope per nested repository so sibling NestJS apps never leak or cancel.
        let mut global_prefixes_by_repo: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (fi, list) in mounts.iter().enumerate() {
            let scope = repo_scope_for_path(&files[fi].rel_path, repo_prefixes);
            for m in list {
                if m.target == GLOBAL_MOUNT_TARGET {
                    global_prefixes_by_repo
                        .entry(scope)
                        .or_default()
                        .push(m.prefix.as_str());
                }
            }
        }
        for list in global_prefixes_by_repo.values_mut() {
            list.sort_unstable();
            list.dedup();
        }
        for (fi, contract, owner, scope) in &producers {
            let node = (*fi, owner_name(owner.as_deref(), scope.as_deref()));
            let mut prefixes = graph.prefixes(&node, &mut Vec::new());
            let repo_scope = repo_scope_for_path(&files[*fi].rel_path, repo_prefixes);
            if let (Some(globals), NEST_PACK_ID) = (
                global_prefixes_by_repo.get(repo_scope),
                contract.framework_id.as_str(),
            ) && let [global] = globals.as_slice()
            {
                for prefix in &mut prefixes {
                    *prefix = join_prefix(global, prefix);
                }
            }
            compose(contract, prefixes);
        }
        let producer_lines: BTreeSet<(usize, u32)> =
            producers.iter().map(|(fi, c, _, _)| (*fi, c.line)).collect();

        // Client calls: resolve cross-file URL prefix constants and add client base URLs.
        let mut from_imported_clients = Vec::new();
        for (fi, file) in files.iter().enumerate() {
            for call in &file.client_calls {
                let resolved_url = match &call.prefix_symbol {
                    Some(sym) => match graph.constant(fi, sym, 0) {
                        Some(prefix) => join_prefix(&prefix, &call.url),
                        // Never strip an unresolved prefix to match a bare unprefixed route, and
                        // never drop a client call with a concrete path suffix: mark it with
                        // `UNRESOLVED_PREFIX` so `simulate change_route` can warn/break safely.
                        None if !call.url.is_empty() && call.url.starts_with('/') => {
                            join_prefix(UNRESOLVED_PREFIX, &call.url)
                        }
                        None => continue,
                    },
                    None => call.url.clone(),
                };
                if !crate::matcher::is_plausible_http_route_path(&resolved_url) {
                    continue;
                }
                let deferred_by_prefix = call.prefix_symbol.is_some();
                let Some(receiver) = &call.receiver else {
                    if deferred_by_prefix {
                        let eff_method = if call.method.is_empty() {
                            "GET"
                        } else {
                            call.method.as_str()
                        };
                        from_imported_clients.push(EmittedContract {
                            file_id: file.file_id,
                            contract_type: ContractKind::Http,
                            key: http_contract_key(eff_method, &resolved_url),
                            role: ContractRole::Consumer,
                            seq_order: None,
                            line: call.line,
                            symbol_name: call.enclosing_symbol.clone(),
                            framework_id: call.pack_id.clone(),
                        });
                    }
                    continue;
                };
                let client = graph
                    .resolve(fi, receiver, false, &graph.clients, 0)
                    .into_iter()
                    .find(|(f, name)| graph.clients[*f].contains(name));
                let eff_method: &str = if !call.method.is_empty() {
                    call.method.as_str()
                } else {
                    client
                        .as_ref()
                        .and_then(|node| graph.own_method.get(node).map(String::as_str))
                        .unwrap_or("GET")
                };
                let base = client.map(|node| graph.own_prefix.get(&node).cloned().unwrap_or_default());
                let contract = EmittedContract {
                    file_id: file.file_id,
                    contract_type: ContractKind::Http,
                    key: http_contract_key(eff_method, &resolved_url),
                    role: ContractRole::Consumer,
                    seq_order: None,
                    line: call.line,
                    symbol_name: call.enclosing_symbol.clone(),
                    framework_id: call.pack_id.clone(),
                };
                match base {
                    Some(base) if call.confirmed && !deferred_by_prefix => {
                        compose(&contract, vec![base]);
                    }
                    Some(base) => {
                        let key = http_contract_key(eff_method, &join_prefix(&base, &resolved_url));
                        from_imported_clients.push(EmittedContract { key, ..contract });
                    }
                    None if deferred_by_prefix && call.confirmed => {
                        from_imported_clients.push(contract);
                    }
                    // A client that is built elsewhere: its base URL is unknown, its paths are not.
                    None if !call.confirmed
                        && call.rule_id != "wrapper-call"
                        && is_client_name(receiver)
                        && !producer_lines.contains(&(fi, call.line)) =>
                    {
                        from_imported_clients.push(contract);
                    }
                    None => {}
                }
            }
        }
        out.emitted.extend(from_imported_clients);
        out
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
        self.evaluate_scoped(files, existing_contracts, &[])
    }

    fn evaluate_scoped(
        &self,
        files: &[FileFacts],
        existing_contracts: &[EmittedContract],
        repo_prefixes: &[String],
    ) -> EscapeHatchOutput {
        let mut out = EscapeHatchOutput::default();
        let mut by_table: BTreeMap<(&str, String), Vec<MigrationStep>> = BTreeMap::new();

        for f in files {
            let repo_scope = repo_scope_for_path(&f.rel_path, repo_prefixes);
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
                by_table
                    .entry((repo_scope, table_name))
                    .or_default()
                    .push(MigrationStep {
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

        for ((_repo_scope, table_name), mut steps) in by_table {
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
    path_to_id: &BTreeMap<String, usize>,
) -> Option<usize> {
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
