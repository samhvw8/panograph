//! Runs the `ts_query` rules of the framework packs on the live syntax tree.
//!
//! Every walker parses through [`crate::tree::parse`]. While an extraction is active on this thread,
//! that function hands each finished tree to [`observe`], so queries run in the single extraction
//! pass and the tree is dropped as before. Queries compile once per rule and language.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use pano_contracts::{
    ContractRole, DependencySet, EnvAccessRole, EnvKeyOnly, ExtractedRoute, FileFacts,
    HttpClientCall, LiteralFact, PackRegistry, RouterMount, RulePrimitive, SchemaFact,
    SchemaFactKind, SynthesizedCallHint, TS_QUERY_CAPTURES, TopicEvent, TsQueryEmitKind,
    di_contract_key, env_contract_key, join_route_path, table_contract_key, topic_contract_key,
};
use pano_core::{ContractKind, FileId};
use thiserror::Error;
use tree_sitter::{
    Node, Query, QueryCursor, QueryCursorOptions, QueryCursorState, StreamingIterator,
};

use crate::tree::{Tree, Utf16Map};

/// Most in-progress matches one query may hold; beyond it tree-sitter drops the earliest ones.
pub const QUERY_MATCH_LIMIT: u32 = 10_000;

/// Longest time one query may take on one file. Built-in queries need a few milliseconds; the limit
/// stops a project query that makes tree-sitter track thousands of partial matches.
const QUERY_TIME_LIMIT: Duration = Duration::from_secs(2);

/// Longest text kept for a handler, router or edge name.
const MAX_NAME_LEN: usize = 160;

/// A `ts_query` rule that cannot run.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("ts_query rule '{pack_id}/{rule_id}' is invalid for {language}: {message}")]
pub struct TsQueryError {
    pub pack_id: String,
    pub rule_id: String,
    pub language: String,
    pub message: String,
}

struct PyWrapperBody {
    url_param_idx: usize,
    method_param_idx: Option<usize>,
    prefix: String,
    prefix_sym: Option<String>,
    method: String,
    inner_lines: Vec<u32>,
}

/// One rule, with a compiled query per language it has met.
#[derive(Debug)]
struct QueryRule {
    pack_id: String,
    rule_id: String,
    languages: Vec<String>,
    spec: Spec,
    compiled: Mutex<HashMap<String, Arc<Result<CompiledQuery, TsQueryError>>>>,
}

#[derive(Debug)]
struct Spec {
    query: String,
    emit: TsQueryEmitKind,
    contract_kind: Option<ContractKind>,
    role: Option<ContractRole>,
    default_method: Option<String>,
    key_prefix: String,
    label: Option<String>,
    capture_map: BTreeMap<String, String>,
    requires: Vec<String>,
    paths: Vec<String>,
    inject_language: Option<String>,
}

#[derive(Debug)]
struct CompiledQuery {
    query: Query,
    /// Standard capture name of each capture index; `None` for private `_name` captures.
    captures: Vec<Option<&'static str>>,
}

/// The `ts_query` rules of a set of packs, ready to run during extraction.
#[derive(Debug, Default)]
pub struct TsQuerySet {
    rules: Vec<QueryRule>,
}

impl TsQuerySet {
    /// Rules of the packs that `deps` activates, compiled now for every language they name.
    ///
    /// # Errors
    /// The first query that tree-sitter or the capture check rejects.
    pub fn from_registry(
        registry: &PackRegistry,
        deps: &DependencySet,
    ) -> Result<Self, TsQueryError> {
        let set = Self::collect(registry, Some(deps));
        set.compile_where(|_| true)?;
        Ok(set)
    }

    fn compile_where(&self, wanted: impl Fn(&QueryRule) -> bool) -> Result<(), TsQueryError> {
        for rule in self.rules.iter().filter(|r| wanted(r)) {
            for language in &rule.languages {
                if let Err(e) = &*rule.compiled(language) {
                    return Err(e.clone());
                }
            }
        }
        Ok(())
    }

    /// Rules of every built-in pack. Extraction runs before dependencies are known, so each rule
    /// is limited by its text and path hints here, and `ContractEngine` drops the facts of packs
    /// that turn out to be inactive.
    #[must_use]
    pub fn builtin() -> &'static Arc<Self> {
        static BUILTIN: LazyLock<Arc<TsQuerySet>> = LazyLock::new(|| {
            // A built-in pack that does not parse fails ContractEngine::with_defaults as well.
            Arc::new(
                PackRegistry::with_builtins()
                    .map(|r| TsQuerySet::collect(&r, None))
                    .unwrap_or_default(),
            )
        });
        &BUILTIN
    }

    /// Rules of every pack in `registry`, limited like [`Self::builtin`]. Rules of packs that are
    /// not built in are compiled now, so a mistake in a project pack stops the run.
    ///
    /// # Errors
    /// The first project query that tree-sitter or the capture check rejects.
    pub fn for_project(registry: &PackRegistry) -> Result<Self, TsQueryError> {
        let builtins = PackRegistry::with_builtins().unwrap_or_default();
        let set = Self::collect(registry, None);
        let is_builtin = |id: &str| registry.get(id) == builtins.get(id);
        set.compile_where(|rule| !is_builtin(&rule.pack_id))?;
        Ok(set)
    }

    /// Number of rules in the set.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// True when the set holds no rule.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    fn collect(registry: &PackRegistry, deps: Option<&DependencySet>) -> Self {
        let packs = match deps {
            Some(deps) => registry.active_packs(deps),
            None => registry.all_packs(),
        };
        let mut rules = Vec::new();
        for pack in packs {
            for rule in &pack.rules {
                let RulePrimitive::TsQuery {
                    query,
                    emit,
                    contract_kind,
                    role,
                    default_method,
                    key_prefix,
                    label,
                    capture_map,
                    requires,
                    paths,
                    inject_language,
                } = &rule.primitive
                else {
                    continue;
                };
                let languages = if rule.languages.is_empty() {
                    &pack.languages
                } else {
                    &rule.languages
                };
                rules.push(QueryRule {
                    pack_id: pack.id.clone(),
                    rule_id: rule.id.clone(),
                    languages: languages.iter().map(|l| l.to_ascii_lowercase()).collect(),
                    spec: Spec {
                        query: query.clone(),
                        emit: *emit,
                        contract_kind: *contract_kind,
                        role: *role,
                        default_method: default_method.clone(),
                        key_prefix: key_prefix.clone().unwrap_or_default(),
                        label: label.clone(),
                        capture_map: capture_map.clone(),
                        requires: requires.clone(),
                        paths: paths.clone(),
                        inject_language: inject_language.clone(),
                    },
                    compiled: Mutex::default(),
                });
            }
        }
        Self { rules }
    }
}

impl QueryRule {
    fn compiled(&self, language: &str) -> Arc<Result<CompiledQuery, TsQueryError>> {
        let mut cache = self.compiled.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(hit) = cache.get(language) {
            return Arc::clone(hit);
        }
        let built = Arc::new(self.compile(language).map_err(|message| TsQueryError {
            pack_id: self.pack_id.clone(),
            rule_id: self.rule_id.clone(),
            language: language.to_owned(),
            message,
        }));
        cache.insert(language.to_owned(), Arc::clone(&built));
        built
    }

    fn compile(&self, language: &str) -> Result<CompiledQuery, String> {
        let grammar = crate::langs::grammar_for(language)
            .ok_or_else(|| "no tree-sitter grammar".to_owned())?;
        let query = Query::new(&grammar, &self.spec.query).map_err(|e| {
            format!(
                "{:?} error at {}:{}: {}",
                e.kind,
                e.row + 1,
                e.column + 1,
                e.message
            )
        })?;
        let mut captures = Vec::new();
        for name in query.capture_names() {
            if name.starts_with('_') {
                captures.push(None);
                continue;
            }
            let mapped = self
                .spec
                .capture_map
                .get(*name)
                .map_or(*name, String::as_str);
            let standard = TS_QUERY_CAPTURES
                .iter()
                .copied()
                .find(|c| *c == mapped)
                .ok_or_else(|| {
                    let allowed = self.spec.emit.allowed_captures();
                    format!(
                        "unknown capture '@{name}' (valid captures for emit = \"{}\": @{}; predicate-only captures start with '@_')",
                        self.spec.emit.as_str(),
                        allowed.join(", @")
                    )
                })?;
            captures.push(Some(standard));
        }
        let required = self.spec.emit.required_captures();
        if !captures.iter().flatten().any(|c| required.contains(c)) {
            return Err(format!("the query binds none of @{}", required.join(", @")));
        }
        Ok(CompiledQuery { query, captures })
    }

    fn applies_to(&self, language: &str, rel_path: &str, source: &str) -> bool {
        let hit = |needles: &[String], text: &str| {
            needles.is_empty() || needles.iter().any(|n| text.contains(n.as_str()))
        };
        self.languages.iter().any(|l| l == language)
            && hit(&self.spec.paths, rel_path)
            && hit(&self.spec.requires, source)
    }
}

// ----------------------------------------------------------------------------
// Collection during the parse
// ----------------------------------------------------------------------------

/// Facts that the queries found in one file.
#[derive(Debug, Default)]
pub(crate) struct Collected {
    routes: Vec<ExtractedRoute>,
    client_calls: Vec<HttpClientCall>,
    mounts: Vec<RouterMount>,
    pub(crate) topic_events: Vec<TopicEvent>,
    call_hints: Vec<SynthesizedCallHint>,
    /// Top-level names of the file. `None` marks a name with no single string value.
    constants: BTreeMap<String, Option<String>>,
    /// Static URL base definitions (composed templates, object members, fallbacks, defaults).
    url_defs: BTreeMap<String, String>,
    /// Inner `fetch(...)` lines inside thin HTTP wrapper bodies suppressed from `builder_call_route`.
    suppressed_call_lines: HashSet<u32>,
    pub(crate) cst: crate::cst_facts::CstCollected,
    pub(crate) value_reads: Vec<crate::value_reads::Read>,
    pub(crate) shadowed_names: Vec<(u32, u16, String)>,
    pub(crate) warnings: Vec<String>,
    warned_malformed: HashSet<(String, String, String)>,
}

impl Collected {
    /// Emit at most one deduplicated soft warning per `(file, pack_id, rule_id)` when a
    /// single `.scm` capture or injection match is malformed/out-of-bounds.
    pub(crate) fn warn_malformed_once(
        &mut self,
        rel_path: &str,
        pack_id: &str,
        rule_id: &str,
        detail: &str,
    ) {
        if self.warned_malformed.insert((
            rel_path.to_owned(),
            pack_id.to_owned(),
            rule_id.to_owned(),
        )) {
            self.warnings.push(format!(
                "ts_query rule '{pack_id}/{rule_id}' in '{rel_path}': {detail} (skipped malformed match; valid siblings retained)"
            ));
        }
    }

    /// Move the facts into `facts`, sorted and without repeats.
    pub(crate) fn append_to(self, facts: &mut FileFacts) {
        self.cst.apply_to(facts);
        facts.routes.extend(self.routes);
        facts.client_calls.extend(self.client_calls);
        facts.mounts.extend(self.mounts);
        facts.topic_events.extend(self.topic_events);
        facts.call_hints.extend(self.call_hints);
        facts.routes.sort_by(|a, b| {
            (a.line, &a.path, &a.method, &a.rule_id).cmp(&(b.line, &b.path, &b.method, &b.rule_id))
        });
        facts.routes.dedup();
        facts
            .client_calls
            .sort_by(|a, b| (a.line, &a.url, &a.method).cmp(&(b.line, &b.url, &b.method)));
        facts.client_calls.dedup();
        facts
            .mounts
            .sort_by(|a, b| (a.line, &a.target, &a.prefix).cmp(&(b.line, &b.target, &b.prefix)));
        facts.mounts.dedup();
        facts
            .topic_events
            .sort_by(|a, b| (a.line, &a.key, a.role).cmp(&(b.line, &b.key, b.role)));
        facts.topic_events.dedup();
        facts
            .call_hints
            .sort_by(|a, b| (a.line, &a.to, &a.label).cmp(&(b.line, &b.to, &b.label)));
        facts.call_hints.dedup();
        facts.shadowed_names.extend(self.shadowed_names);
        facts.shadowed_names.sort();
        facts.shadowed_names.dedup();
        facts.string_constants.extend(
            self.constants
                .into_iter()
                .filter_map(|(name, value)| Some((name, value?))),
        );
        facts.url_defs.extend(self.url_defs);
        if !self.suppressed_call_lines.is_empty() {
            let suppressed = &self.suppressed_call_lines;
            facts
                .calls
                .retain(|c| !(c.callee == "fetch" && suppressed.contains(&c.line)));
        }
    }
}

struct Active {
    set: Arc<TsQuerySet>,
    rel_path: String,
    /// Text of the whole document when its parts are parsed one by one (Vue, Svelte, Astro).
    document: Option<String>,
    out: Collected,
}

thread_local! {
    static ACTIVE: RefCell<Option<Active>> = const { RefCell::new(None) };
}

/// Clears the collector when an extraction ends, also when it panics.
struct ClearOnDrop;

impl Drop for ClearOnDrop {
    fn drop(&mut self) {
        ACTIVE.with(|a| a.borrow_mut().take());
    }
}

/// Run `extract` and collect query facts from every tree it parses.
pub(crate) fn collecting<T>(
    set: &Arc<TsQuerySet>,
    rel_path: &str,
    document: Option<&str>,
    extract: impl FnOnce() -> T,
) -> (T, Collected) {
    ACTIVE.with(|a| {
        *a.borrow_mut() = Some(Active {
            set: Arc::clone(set),
            rel_path: rel_path.to_owned(),
            document: document.map(str::to_owned),
            out: Collected::default(),
        });
    });
    let _clear = ClearOnDrop;
    let result = extract();
    let out = ACTIVE.with(|a| a.borrow_mut().take()).map(|a| a.out);
    (result, out.unwrap_or_default())
}

/// Forget what the current extraction collected, before the same text is parsed again.
pub(crate) fn restart() {
    ACTIVE.with(|a| {
        if let Some(active) = a.borrow_mut().as_mut() {
            active.out = Collected::default();
        }
    });
}

/// Run every applicable rule on a freshly parsed tree.
pub(crate) fn observe(tree: &Tree, source: &str, language: &str) {
    ACTIVE.with(|a| {
        let mut slot = a.borrow_mut();
        let Some(active) = slot.as_mut() else {
            return;
        };
        let line_offset = match &active.document {
            None => 0,
            // A part whose text a pre-parse hook rewrote has no known place in the document.
            Some(doc) => match doc.find(source) {
                Some(at) => doc[..at].bytes().filter(|b| *b == b'\n').count(),
                None => return,
            },
        };
        let set = Arc::clone(&active.set);
        let (raw, map) = tree.raw();
        let mut doc = Doc {
            root: raw.root_node(),
            map,
            source,
            line_offset: u32::try_from(line_offset).unwrap_or(0),
            url_defs: BTreeMap::new(),
            url_symbol_aliases: BTreeMap::new(),
            express_routers: HashSet::new(),
            http_client_vars: HashSet::new(),
            py_client_base_urls: Vec::new(),
        };
        doc.collect_url_defs(language);
        doc.collect_express_routers(language);
        doc.collect_python_http_clients(language);
        active.out.url_defs.extend(doc.url_defs.clone());
        let pos = crate::scope_tree::CstPos {
            source,
            map,
            line_offset: doc.line_offset,
        };
        let scopes = crate::scope_tree::ScopeTree::build(doc.root, pos, language);
        crate::cst_facts::collect(
            doc.root,
            pos,
            &scopes,
            &active.rel_path,
            language,
            &mut active.out.cst,
        );
        run_rules(&set, &doc, &active.rel_path, language, 0, &mut active.out);
        doc.expand_http_wrappers(language, &mut active.out);
        let wf = crate::wrapper_flow::summarize_and_expand(doc.root, pos, language, &doc.url_defs);
        active.out.suppressed_call_lines.extend(wf.suppressed_lines);
        for m in wf.mounts {
            if !active
                .out
                .mounts
                .iter()
                .any(|existing| existing.target == m.target && existing.owner == m.owner)
            {
                active.out.mounts.push(m);
            }
        }
        for c in wf.client_calls {
            if !active
                .out
                .client_calls
                .iter()
                .any(|existing| existing.line == c.line && existing.url == c.url && existing.method == c.method)
            {
                active.out.client_calls.push(c);
            }
        }
        doc.path_constants(language, &mut active.out.constants);
        let source = crate::value_reads::Source {
            root: doc.root,
            text: &|n| doc.text(n),
            line: &|n| doc.line_of(n),
            // A tree of UTF-16 text counts two bytes per unit; node spans count units.
            col: &|n| n.start_position().column / if doc.map.is_some() { 2 } else { 1 },
        };
        crate::value_reads::collect(
            &source,
            language,
            &mut active.out.value_reads,
            &mut active.out.shadowed_names,
        );
    });
}

/// Run CST facts and applicable `ts_query` rules on an injected guest syntax tree without
/// touching the thread-local `ACTIVE` collector (safe inside nested host->guest injections).
#[allow(clippy::too_many_arguments)]
pub(crate) fn observe_guest_tree(
    tree: &Tree,
    source: &str,
    line_offset: u32,
    rel_path: &str,
    language: &str,
    set: &Arc<TsQuerySet>,
    depth: u8,
    out: &mut Collected,
) {
    if depth >= crate::injection::MAX_INJECTION_DEPTH || crate::stack::exhausted() {
        return;
    }
    let (raw, map) = tree.raw();
    let mut doc = Doc {
        root: raw.root_node(),
        map,
        source,
        line_offset,
        url_defs: BTreeMap::new(),
        url_symbol_aliases: BTreeMap::new(),
        express_routers: HashSet::new(),
        http_client_vars: HashSet::new(),
        py_client_base_urls: Vec::new(),
    };
    if matches!(language, "javascript" | "typescript" | "tsx" | "jsx") {
        doc.collect_url_defs(language);
        doc.collect_express_routers(language);
        let pos = crate::scope_tree::CstPos {
            source,
            map,
            line_offset,
        };
        let scopes = crate::scope_tree::ScopeTree::build(doc.root, pos, language);
        crate::cst_facts::collect(doc.root, pos, &scopes, rel_path, language, &mut out.cst);
    }
    run_rules(set, &doc, rel_path, language, depth, out);
}

fn run_rules(
    set: &Arc<TsQuerySet>,
    doc: &Doc<'_>,
    rel_path: &str,
    language: &str,
    depth: u8,
    out: &mut Collected,
) {
    let mut scopes: Vec<ScopeRange<'_>> = Vec::new();
    let mut found: Vec<(&QueryRule, Vec<Bound<'_>>)> = Vec::new();
    for rule in &set.rules {
        if !rule.applies_to(language, rel_path, doc.source) {
            continue;
        }
        let compiled = rule.compiled(language);
        let compiled = match &*compiled {
            Ok(c) => c,
            Err(e) => {
                out.warnings.push(e.to_string());
                continue;
            }
        };
        let (matches, exceeded, had_malformed) = doc.matches(compiled);
        if had_malformed {
            out.warn_malformed_once(
                rel_path,
                &rule.pack_id,
                &rule.rule_id,
                "skipped match with error/missing/out-of-bounds capture",
            );
        }
        if exceeded {
            out.warnings.push(format!(
                "ts_query rule '{}/{}' passed the limit of {QUERY_MATCH_LIMIT} pending matches or {} s in '{rel_path}'; some matches are missing",
                rule.pack_id, rule.rule_id, QUERY_TIME_LIMIT.as_secs()
            ));
        }
        if rule.spec.emit == TsQueryEmitKind::Scope {
            scopes.extend(
                matches
                    .iter()
                    .filter_map(|m| doc.scope(&rule.pack_id, &rule.spec.key_prefix, m)),
            );
        } else if !matches.is_empty() {
            found.push((rule, matches));
        }
    }
    // Outermost scope first, so prefixes join in reading order.
    scopes.sort_by_key(|s| (s.body.start, std::cmp::Reverse(s.body.end)));
    let mut pending_injections: Vec<crate::injection::InjectionJob> = Vec::new();
    for (rule, matches) in found {
        for m in &matches {
            doc.emit(rule, m, &scopes, rel_path, out, &mut pending_injections);
        }
    }
    if depth < crate::injection::MAX_INJECTION_DEPTH {
        for job in &pending_injections {
            crate::injection::run_injection_job(
                job,
                doc.source,
                doc.line_offset,
                rel_path,
                set,
                depth,
                out,
            );
        }
    }
}

// ----------------------------------------------------------------------------
// One match -> facts
// ----------------------------------------------------------------------------

/// The captures of one match, in source order, under their standard names.
#[derive(Debug, Clone, PartialEq)]
struct Bound<'t>(Vec<(&'static str, Node<'t>)>);

impl<'t> Bound<'t> {
    fn all(&self, name: &str) -> impl Iterator<Item = Node<'t>> {
        self.0
            .iter()
            .filter(move |(n, _)| *n == name)
            .map(|(_, node)| *node)
    }

    fn first(&self, name: &str) -> Option<Node<'t>> {
        self.all(name).next()
    }

    /// True when `other` binds everything this match binds, and more.
    fn is_part_of(&self, other: &Self) -> bool {
        self.0.len() < other.0.len() && self.0.iter().all(|c| other.0.contains(c))
    }
}

struct ScopeRange<'r> {
    pack_id: &'r str,
    body: Range<usize>,
    prefix: String,
    name: Option<String>,
    /// Rails `collection do`: drop the `:id` of the enclosing resource.
    collection: bool,
}

struct Doc<'t> {
    root: Node<'t>,
    map: Option<&'t Utf16Map>,
    source: &'t str,
    line_offset: u32,
    url_defs: BTreeMap<String, String>,
    url_symbol_aliases: BTreeMap<String, String>,
    express_routers: HashSet<String>,
    http_client_vars: HashSet<String>,
    py_client_base_urls: Vec<(String, String, Option<String>, u32, bool)>,
}

type KnownWrapperMap = HashMap<String, (String, Option<String>, String, usize, Option<usize>)>;

struct WrapperBodyInfo {
    fixed_prefix: String,
    prefix_symbol: Option<String>,
    default_method: String,
    url_param_idx: usize,
    method_param_idx: Option<usize>,
    opts_param_idx: Option<usize>,
    inner_lines: [u32; 2],
}

impl<'t> Doc<'t> {
    fn utf8_range(&self, node: Node<'t>) -> Option<Range<usize>> {
        let range = self.map.map_or(node.byte_range(), |m| {
            m.to8(node.start_byte())..m.to8(node.end_byte())
        });
        if range.start <= range.end && self.source.get(range.clone()).is_some() {
            Some(range)
        } else {
            None
        }
    }

    fn capture_is_valid(&self, name: Option<&str>, node: Node<'t>) -> bool {
        if node.is_error() || node.is_missing() {
            return false;
        }
        if self.utf8_range(node).is_none() {
            return false;
        }
        // Scope bodies may enclose a broken sibling statement while still wrapping valid sibling
        // routes; every other captured expression/token must be error-free.
        if name != Some("scope.body") && node.has_error() {
            return false;
        }
        true
    }

    fn match_is_valid(&self, m: &Bound<'t>) -> bool {
        m.0.iter()
            .all(|(name, node)| self.capture_is_valid(Some(*name), *node))
    }

    fn matches(&self, compiled: &CompiledQuery) -> (Vec<Bound<'t>>, bool, bool) {
        let mut cursor = QueryCursor::new();
        cursor.set_match_limit(QUERY_MATCH_LIMIT);
        let mut bound: Vec<Bound<'t>> = Vec::new();
        let mut had_malformed = false;
        // Matches that differ only in private captures are one match.
        let mut seen: HashSet<Vec<(&'static str, usize)>> = HashSet::new();
        // The match limit bounds the memory of a query, not its time: each pending match is
        // compared with the others at every node.
        let started = Instant::now();
        {
            let text = |node: Node<'_>| {
                let range = self.map.map_or(node.byte_range(), |m| {
                    m.to8(node.start_byte())..m.to8(node.end_byte())
                });
                let slice = if range.start <= range.end {
                    self.source.get(range).map(str::as_bytes).unwrap_or_default()
                } else {
                    &[]
                };
                std::iter::once(slice)
            };
            let mut expired = |_: &QueryCursorState| started.elapsed() > QUERY_TIME_LIMIT;
            let options = QueryCursorOptions::new().progress_callback(&mut expired);
            let mut iter = cursor.matches_with_options(&compiled.query, self.root, text, options);
            while let Some(m) = iter.next() {
                let mut malformed = false;
                let mut captures: Vec<(&'static str, Node<'t>)> = Vec::with_capacity(m.captures.len());
                for c in m.captures {
                    let pub_name = compiled.captures[c.index as usize];
                    if !self.capture_is_valid(pub_name, c.node) {
                        malformed = true;
                        break;
                    }
                    if let Some(name) = pub_name {
                        captures.push((name, c.node));
                    }
                }
                if malformed {
                    had_malformed = true;
                    continue;
                }
                captures.sort_by_key(|(name, node)| (node.start_byte(), node.end_byte(), *name));
                captures.dedup();
                if seen.insert(
                    captures
                        .iter()
                        .map(|(name, node)| (*name, node.id()))
                        .collect(),
                ) {
                    bound.push(Bound(captures));
                }
            }
        }
        // An optional capture makes tree-sitter report the match with and without it.
        let exceeded = cursor.did_exceed_match_limit() || started.elapsed() > QUERY_TIME_LIMIT;
        let mut by_capture: HashMap<(&str, usize), Vec<usize>> = HashMap::new();
        for (i, m) in bound.iter().enumerate() {
            for (name, node) in &m.0 {
                by_capture.entry((*name, node.id())).or_default().push(i);
            }
        }
        let is_partial = |m: &Bound<'t>| {
            m.0.first().is_some_and(|(name, node)| {
                by_capture[&(*name, node.id())]
                    .iter()
                    .any(|i| m.is_part_of(&bound[*i]))
            })
        };
        let kept = bound.iter().filter(|m| !is_partial(m)).cloned().collect();
        (kept, exceeded, had_malformed)
    }

    fn text(&self, node: Node<'t>) -> &'t str {
        let Some(range) = self.utf8_range(node) else {
            return "";
        };
        self.source.get(range).unwrap_or("")
    }

    fn line_of(&self, node: Node<'t>) -> u32 {
        self.line_offset + u32::try_from(node.start_position().row + 1).unwrap_or(u32::MAX)
    }

    /// Line of the call that holds `node` as an argument, else of `node` itself. The line-based
    /// call facts and route nodes use the same line.
    fn call_line(&self, node: Node<'t>) -> u32 {
        let mut cur = node;
        for _ in 0..6 {
            let Some(parent) = cur.parent() else { break };
            if parent.kind().contains("argument") && !parent.kind().ends_with("argument") {
                return self.line_of(parent);
            }
            if parent.kind().ends_with("statement") || parent.kind().contains("block") {
                break;
            }
            cur = parent;
        }
        self.line_of(node)
    }

    /// Text of a node used as a name: one line, bounded.
    fn name(&self, node: Node<'t>) -> Option<String> {
        let text = self.text(node).trim();
        (!text.is_empty() && text.len() <= MAX_NAME_LEN && !text.contains('\n'))
            .then(|| text.to_owned())
    }

    /// Value of a string-like node: a literal, a template (with same-file constant holes
    /// expanded), a concatenation, a Ruby symbol, or an identifier bound to a string in the same
    /// file.
    fn literal(&self, node: Node<'t>) -> Option<String> {
        let kind = node.kind();
        let text = self.text(node).trim();
        if kind.ends_with("content")
            || kind.ends_with("fragment")
            || matches!(kind, "line_str_text" | "template_literal")
        {
            return Some(text.to_owned());
        }
        if kind == "template_string" {
            let (url, prefix_sym) = self.template_string_parts(node);
            if prefix_sym.is_none() {
                return url;
            }
            // Fall through to raw unquote only if a non-client caller expects the raw template.
            return unquote(text).map(str::to_owned);
        }
        if let Some(inner) = unquote(text) {
            // `"a" + b + "c"` also starts and ends with a quote.
            if !matches!(kind, "binary_expression" | "binary_operator" | "binary") {
                return Some(inner.to_owned());
            }
        }
        if kind.contains("symbol") {
            return Some(
                text.trim_start_matches(':')
                    .trim_end_matches(':')
                    .to_owned(),
            );
        }
        if matches!(
            kind,
            "binary_expression" | "binary_operator" | "binary" | "additive_expression"
        ) {
            let mut joined = String::new();
            let mut known = false;
            let mut walk = node.walk();
            for part in node.named_children(&mut walk) {
                match self.literal(part) {
                    Some(s) => {
                        known = true;
                        joined.push_str(&s);
                    }
                    None => joined.push_str("${expr}"),
                }
            }
            return known.then_some(joined);
        }
        if kind == "identifier" && text == "root" {
            // Rails `root 'home#index'`: the call itself is the path.
            return Some("/".to_owned());
        }
        if kind.contains("identifier") || kind == "constant" || kind == "name" {
            return string_constant(self.source, text);
        }
        None
    }

    /// Split a JS/TS `template_string` into `(url, leading_prefix_symbol)`.
    ///
    /// Substitutes same-file string/URL constants (`${BASE}`) inline; when the leading hole is an
    /// unshadowed imported constant (`${API_BASE}/items/${id}`), returns the remaining path with
    /// `prefix_symbol = Some("API_BASE")` so `RouterMountPack` can resolve it across files. When
    /// the leading hole is a locally shadowed parameter/variable or an unresolvable expression, emits
    /// `UNRESOLVED_PREFIX` so it never strips the prefix to match bare `/items/:id`.
    fn template_string_parts(&self, node: Node<'t>) -> (Option<String>, Option<String>) {
        self.template_string_parts_depth(node, 0)
    }

    fn template_string_parts_depth(
        &self,
        node: Node<'t>,
        depth: usize,
    ) -> (Option<String>, Option<String>) {
        self.template_string_urls_depth(node, depth)
            .into_iter()
            .next()
            .unwrap_or((None, None))
    }

    fn template_string_urls_depth(
        &self,
        node: Node<'t>,
        depth: usize,
    ) -> Vec<(Option<String>, Option<String>)> {
        let mut states: Vec<(String, Option<String>)> = vec![(String::new(), None)];
        let mut walk = node.walk();
        let mut at_start = true;
        for child in node.named_children(&mut walk) {
            match child.kind() {
                "string_fragment" | "string_content" => {
                    let frag = self.text(child);
                    if !frag.is_empty() {
                        at_start = false;
                        for (out, _) in &mut states {
                            if out == "/" && frag.starts_with('/') {
                                out.clear();
                            }
                            out.push_str(frag);
                        }
                    }
                }
                "template_substitution" | "interpolation" => {
                    let inner = child.named_child(0);
                    let mut handled = false;
                    if let Some(expr) = inner {
                        if let Some(sym) = self.constant_name(expr) {
                            let head = sym.split('.').next().unwrap_or(&sym);
                            if !sym.contains('.')
                                && depth < 4
                                && let Some(local_urls) = self.local_var_urls(node, &sym, depth + 1)
                            {
                                let usable: Vec<(String, Option<String>)> = local_urls
                                    .into_iter()
                                    .filter_map(|(u, s)| {
                                        let u = u?;
                                        if s.is_none() || at_start {
                                            Some((u, s))
                                        } else {
                                            None
                                        }
                                    })
                                    .collect();
                                if !usable.is_empty() {
                                    let mut next_states = Vec::new();
                                    for (out, psym) in &states {
                                        for (u, sub_sym) in &usable {
                                            let mut joined = out.clone();
                                            joined.push_str(u);
                                            let next_sym = if at_start && psym.is_none() {
                                                sub_sym.clone()
                                            } else {
                                                psym.clone()
                                            };
                                            if !next_states.contains(&(joined.clone(), next_sym.clone()))
                                                && next_states.len() < 8
                                            {
                                                next_states.push((joined, next_sym));
                                            }
                                        }
                                    }
                                    states = next_states;
                                    at_start = false;
                                    handled = true;
                                }
                            }
                            if !handled && self.is_locally_shadowed(node, head) {
                                for (out, psym) in &mut states {
                                    if at_start && psym.is_none() {
                                        out.push_str(pano_contracts::escape::UNRESOLVED_PREFIX);
                                    } else {
                                        out.push_str(self.text(child));
                                    }
                                }
                                at_start = false;
                                handled = true;
                            }
                            if !handled
                                && let Some(val) = self
                                    .url_defs
                                    .get(&sym)
                                    .cloned()
                                    .or_else(|| self.literal(expr))
                            {
                                for (out, _) in &mut states {
                                    out.push_str(&val);
                                }
                                at_start = false;
                                handled = true;
                            }
                            if !handled && at_start {
                                let resolved_sym = self.resolve_symbol_alias(&sym);
                                for (_, psym) in &mut states {
                                    if psym.is_none() {
                                        *psym = Some(resolved_sym.clone());
                                    }
                                }
                                at_start = false;
                                handled = true;
                            }
                        } else if let Some(val) = self
                            .eval_url_expr(expr, &self.url_defs)
                            .or_else(|| self.literal(expr))
                        {
                            for (out, _) in &mut states {
                                out.push_str(&val);
                            }
                            at_start = false;
                            handled = true;
                        } else if matches!(
                            unwrap_expression(expr).kind(),
                            "ternary_expression" | "conditional_expression" | "call_expression"
                        ) && depth < 4
                        {
                            let sub_urls: Vec<(String, Option<String>)> = self
                                .client_urls_depth(expr, depth + 1)
                                .into_iter()
                                .filter_map(|(u, s)| {
                                    let u = u?;
                                    if s.is_none() || at_start {
                                        Some((u, s))
                                    } else {
                                        None
                                    }
                                })
                                .collect();
                            if !sub_urls.is_empty() {
                                let mut next_states = Vec::new();
                                for (out, psym) in &states {
                                    for (u, sub_sym) in &sub_urls {
                                        let mut joined = out.clone();
                                        joined.push_str(u);
                                        let next_sym = if at_start && psym.is_none() {
                                            sub_sym.clone()
                                        } else {
                                            psym.clone()
                                        };
                                        if !next_states.contains(&(joined.clone(), next_sym.clone()))
                                            && next_states.len() < 8
                                        {
                                            next_states.push((joined, next_sym));
                                        }
                                    }
                                }
                                states = next_states;
                                at_start = false;
                                handled = true;
                            } else if at_start {
                                for (out, psym) in &mut states {
                                    if psym.is_none() {
                                        out.push_str(pano_contracts::escape::UNRESOLVED_PREFIX);
                                    }
                                }
                                at_start = false;
                                handled = true;
                            }
                        } else if at_start {
                            for (out, psym) in &mut states {
                                if psym.is_none() {
                                    out.push_str(pano_contracts::escape::UNRESOLVED_PREFIX);
                                }
                            }
                            at_start = false;
                            handled = true;
                        }
                    }
                    if !handled {
                        for (out, _) in &mut states {
                            out.push_str(self.text(child));
                        }
                        at_start = false;
                    }
                }
                "string_start" | "string_end" => {}
                _ => {
                    for (out, _) in &mut states {
                        out.push_str(self.text(child));
                    }
                    at_start = false;
                }
            }
        }
        states
            .into_iter()
            .map(|(out, sym)| (Some(out), sym))
            .collect()
    }

    /// Resolve a client URL expression into `(url, optional_cross_file_prefix_symbol)`.
    fn client_url(&self, node: Node<'t>) -> (Option<String>, Option<String>) {
        self.client_urls(node)
            .into_iter()
            .next()
            .unwrap_or((None, None))
    }

    /// Resolve a client URL expression into all reachable `(url, optional_cross_file_prefix_symbol)`
    /// candidates (covering `let`/reassigned locals, `+=` mutations, ternaries, and same-file URL
    /// helper calls).
    fn client_urls(&self, node: Node<'t>) -> Vec<(Option<String>, Option<String>)> {
        let mut out = Vec::new();
        for pair in self.client_urls_depth(node, 0) {
            if !out.contains(&pair) {
                out.push(pair);
            }
        }
        out
    }

    fn client_urls_depth(
        &self,
        node: Node<'t>,
        depth: usize,
    ) -> Vec<(Option<String>, Option<String>)> {
        if depth > 4 {
            return Vec::new();
        }
        let node = unwrap_expression(node);
        let kind = node.kind();
        if matches!(kind, "ternary_expression" | "conditional_expression") {
            let mut out = Vec::new();
            if let Some(cons) = node.child_by_field_name("consequence") {
                out.extend(self.client_urls_depth(cons, depth + 1));
            }
            if let Some(alt) = node.child_by_field_name("alternative") {
                out.extend(self.client_urls_depth(alt, depth + 1));
            }
            return out;
        }
        if kind == "new_expression"
            && let Some(ctor) = node
                .child_by_field_name("constructor")
                .or_else(|| node.named_child(0))
        {
            let ctor_name = self.text(ctor).trim();
            if matches!(
                ctor_name,
                "URL"
                    | "Request"
                    | "window.URL"
                    | "globalThis.URL"
                    | "window.Request"
                    | "globalThis.Request"
            ) && let Some(args) = node.child_by_field_name("arguments")
                && let Some(arg0) = args.named_child(0)
            {
                let mut out = Vec::new();
                for (mut u0, sym0) in self.client_urls_depth(arg0, depth + 1) {
                    if let Some(ref u) = u0 {
                        if u.starts_with("http://") || u.starts_with("https://") {
                            u0 = Some(strip_url_origin(u));
                        } else if ctor_name.ends_with("URL")
                            && sym0.is_none()
                            && !u.starts_with('/')
                            && let Some(arg1) = args.named_child(1)
                            && let Some(base_path) = self.eval_url_expr(arg1, &self.url_defs)
                        {
                            u0 = Some(join_route_path(&base_path, u));
                        }
                    }
                    out.push((u0, sym0));
                }
                return out;
            }
        }
        if kind == "call_expression"
            && depth < 4
            && let Some(func) = node.child_by_field_name("function").map(unwrap_expression)
            && func.kind() == "identifier"
        {
            let fn_name = self.text(func).trim();
            let helper_urls = self.same_file_url_helper_urls(node, fn_name, depth + 1);
            if !helper_urls.is_empty() {
                return helper_urls;
            }
        }
        if kind == "template_string" {
            return self.template_string_urls_depth(node, depth);
        }
        if kind == "string" {
            let mut sw = node.walk();
            if node.named_children(&mut sw).any(|c| c.kind() == "interpolation") {
                return self.template_string_urls_depth(node, depth);
            }
        }
        if matches!(
            kind,
            "binary_expression" | "binary_operator" | "binary" | "additive_expression"
        ) {
            if let Some(val) = self.eval_url_expr(node, &self.url_defs) {
                return vec![(Some(val), None)];
            }
            let bin_op = node
                .child_by_field_name("operator")
                .map(|o| self.text(o).trim())
                .unwrap_or("");
            if matches!(bin_op, "||" | "??" | "or") {
                let mut out = Vec::new();
                for branch in [
                    node.child_by_field_name("left").or_else(|| node.named_child(0)),
                    node.child_by_field_name("right").or_else(|| node.named_child(1)),
                ]
                .into_iter()
                .flatten()
                {
                    for (u, sym) in self.client_urls_depth(branch, depth + 1) {
                        let norm_u = u.map(|s| {
                            if s.starts_with("http://") || s.starts_with("https://") {
                                normalize_static_url_value(&s).unwrap_or(s)
                            } else {
                                s
                            }
                        });
                        if !out.contains(&(norm_u.clone(), sym.clone())) {
                            out.push((norm_u, sym));
                        }
                    }
                }
                return out;
            }
            let mut parts = Vec::new();
            let mut stack = vec![node];
            while let Some(cur) = stack.pop() {
                if matches!(
                    cur.kind(),
                    "binary_expression" | "binary_operator" | "binary" | "additive_expression"
                ) {
                    let mut walk = cur.walk();
                    let children: Vec<_> = cur.named_children(&mut walk).collect();
                    for c in children.into_iter().rev() {
                        stack.push(c);
                    }
                } else {
                    parts.push(cur);
                }
            }
            if let Some((&first, rest)) = parts.split_first() {
                let first_sym = self.constant_name(first);
                if let Some(sym) = first_sym.as_deref()
                    && !sym.contains('.')
                    && depth < 4
                    && let Some(local_urls) = self.local_var_urls(node, sym, depth + 1)
                {
                    let mut out = Vec::new();
                    for (fu, fsym) in local_urls {
                        let Some(mut joined) = fu else {
                            continue;
                        };
                        for &part in rest {
                            match self.literal(part) {
                                Some(s) => joined.push_str(&s),
                                None => joined.push_str("${expr}"),
                            }
                        }
                        out.push((Some(joined), fsym));
                    }
                    return out;
                }
                let first_shadowed = first_sym
                    .as_deref()
                    .is_some_and(|s| self.is_locally_shadowed(node, s.split('.').next().unwrap_or(s)));
                let first_val = if first_shadowed {
                    None
                } else {
                    first_sym
                        .as_deref()
                        .and_then(|s| self.url_defs.get(s).cloned())
                        .or_else(|| self.literal(first))
                };
                if let Some(mut joined) = first_val {
                    for &part in rest {
                        match self.literal(part) {
                            Some(s) => {
                                if joined == "/" && s.starts_with('/') {
                                    joined.clear();
                                }
                                joined.push_str(&s);
                            }
                            None => joined.push_str("${expr}"),
                        }
                    }
                    return vec![(Some(joined), None)];
                }
                {
                    let mut joined = String::new();
                    let mut known = false;
                    for &part in rest {
                        match self.literal(part) {
                            Some(s) => {
                                known = true;
                                joined.push_str(&s);
                            }
                            None => joined.push_str("${expr}"),
                        }
                    }
                    if known {
                        if !first_shadowed && let Some(sym) = first_sym {
                            return vec![(Some(joined), Some(self.resolve_symbol_alias(&sym)))];
                        }
                        if joined.starts_with('/') {
                            return vec![(
                                Some(format!(
                                    "{}{joined}",
                                    pano_contracts::escape::UNRESOLVED_PREFIX
                                )),
                                None,
                            )];
                        }
                    }
                }
            }
            return self
                .literal(node)
                .map(|s| vec![(Some(s), None)])
                .unwrap_or_default();
        }
        if let Some(sym) = self.constant_name(node) {
            if !sym.contains('.')
                && depth < 4
                && let Some(local_urls) = self.local_var_urls(node, &sym, depth + 1)
            {
                return local_urls;
            }
            let head = sym.split('.').next().unwrap_or(&sym);
            if self.is_locally_shadowed(node, head) {
                return Vec::new();
            }
            if let Some(val) = self.url_defs.get(&sym).cloned().or_else(|| self.literal(node)) {
                return vec![(Some(val), None)];
            }
            return vec![(Some(String::new()), Some(self.resolve_symbol_alias(&sym)))];
        }
        if let Some(val) = self.eval_url_expr(node, &self.url_defs) {
            return vec![(Some(val), None)];
        }
        if let Some(lit) = self.literal(node) {
            return vec![(Some(lit), None)];
        }
        Vec::new()
    }

    /// Resolve a same-file `const`/`let`/`var` binding (`name`) at `node` into all URL values
    /// reachable before `node`. Returns `None` when `name` is not declared in an enclosing block
    /// (so imported or module-level constants continue to resolve via `url_defs` / `prefix_symbol`),
    /// or `Some(urls)` when `name` is declared locally (including mutated `let` variables and `+=`
    /// query/path appends).
    fn local_var_urls(
        &self,
        node: Node<'t>,
        name: &str,
        depth: usize,
    ) -> Option<Vec<(Option<String>, Option<String>)>> {
        if depth > 4 {
            return None;
        }
        let mut cur = node.parent();
        let mut enclosing_blocks = Vec::new();
        while let Some(p) = cur {
            let k = p.kind();
            if matches!(
                k,
                "function_declaration"
                    | "function_expression"
                    | "function"
                    | "arrow_function"
                    | "generator_function"
                    | "generator_function_declaration"
                    | "method_definition"
            ) {
                if let Some(params) = p
                    .child_by_field_name("parameters")
                    .or_else(|| p.child_by_field_name("parameter"))
                    && self.pattern_binds_name(params, name)
                {
                    return None;
                }
                break;
            } else if k == "catch_clause" {
                if let Some(param) = p.child_by_field_name("parameter")
                    && self.pattern_binds_name(param, name)
                {
                    return None;
                }
            } else if k == "statement_block" {
                enclosing_blocks.push(p);
            }
            cur = p.parent();
        }
        if enclosing_blocks.is_empty() {
            enclosing_blocks.push(self.root);
        }
        let usage_start = node.start_byte();
        let mut found_decl: Option<(Node<'t>, usize, Option<Node<'t>>)> = None;
        for &block in &enclosing_blocks {
            let mut walk = block.walk();
            for stmt in block.named_children(&mut walk) {
                if stmt.start_byte() >= usage_start {
                    break;
                }
                if matches!(stmt.kind(), "lexical_declaration" | "variable_declaration") {
                    let mut sw = stmt.walk();
                    for decl in stmt.named_children(&mut sw) {
                        if decl.kind() == "variable_declarator"
                            && let Some(lhs) = decl.child_by_field_name("name")
                            && self.pattern_binds_name(lhs, name)
                        {
                            if lhs.kind() != "identifier" {
                                return Some(Vec::new());
                            }
                            found_decl = Some((block, stmt.end_byte(), decl.child_by_field_name("value")));
                            break;
                        }
                    }
                    if found_decl.is_some() {
                        break;
                    }
                }
            }
            if found_decl.is_some() {
                break;
            }
        }
        let (decl_block, decl_end, init_node) = found_decl?;
        // At module top-level, let immutable constants resolve via `url_defs` / `url_symbol_aliases`.
        if decl_block.id() == self.root.id()
            && (self.url_defs.contains_key(name) || self.url_symbol_aliases.contains_key(name))
        {
            return None;
        }
        let mut current: Vec<(Option<String>, Option<String>)> = init_node
            .map(|init| self.client_urls_depth(init, depth + 1))
            .unwrap_or_default();
        let enclosing_block_ids: HashSet<usize> = enclosing_blocks.iter().map(Node::id).collect();
        self.apply_local_mutations(
            decl_block,
            name,
            decl_end,
            usage_start,
            &enclosing_block_ids,
            depth,
            &mut current,
        );
        let mut dedup = Vec::new();
        for pair in current {
            if !dedup.contains(&pair) {
                dedup.push(pair);
            }
        }
        Some(dedup)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_local_mutations(
        &self,
        scope: Node<'t>,
        name: &str,
        after_byte: usize,
        before_byte: usize,
        enclosing_block_ids: &HashSet<usize>,
        depth: usize,
        current: &mut Vec<(Option<String>, Option<String>)>,
    ) {
        let mut walk = scope.walk();
        for child in scope.named_children(&mut walk) {
            if child.start_byte() >= before_byte {
                break;
            }
            if child.end_byte() <= after_byte {
                continue;
            }
            if is_js_function(child.kind()) {
                continue;
            }
            if child.kind() == "assignment_expression"
                && let Some(left) = child.child_by_field_name("left")
                && left.kind() == "identifier"
                && self.text(left).trim() == name
                && let Some(right) = child.child_by_field_name("right")
            {
                let rhs = self.client_urls_depth(right, depth + 1);
                let unconditional = child
                    .parent()
                    .filter(|p| p.kind() == "expression_statement")
                    .and_then(|p| p.parent())
                    .is_some_and(|blk| enclosing_block_ids.contains(&blk.id()));
                if unconditional {
                    *current = rhs;
                } else {
                    current.extend(rhs);
                }
                continue;
            }
            if child.kind() == "augmented_assignment_expression"
                && let Some(left) = child.child_by_field_name("left")
                && left.kind() == "identifier"
                && self.text(left).trim() == name
                && child
                    .child_by_field_name("operator")
                    .is_some_and(|op| self.text(op).trim() == "+=")
                && let Some(right) = child.child_by_field_name("right")
            {
                let rhs = self.client_urls_depth(right, depth + 1);
                let unconditional = child
                    .parent()
                    .filter(|p| p.kind() == "expression_statement")
                    .and_then(|p| p.parent())
                    .is_some_and(|blk| enclosing_block_ids.contains(&blk.id()));
                let mut appended = Vec::new();
                let mut all_query_only = !rhs.is_empty();
                let mut saw_unknown = rhs.is_empty();
                for (ru, rsym) in &rhs {
                    if rsym.is_none()
                        && let Some(s) = ru.as_deref()
                    {
                        if s.starts_with('?') || s.starts_with('&') || s.starts_with('#') {
                            continue;
                        }
                        all_query_only = false;
                        if s.starts_with('/') {
                            for (cu, csym) in current.iter() {
                                if let Some(base) = cu.as_deref() {
                                    let joined = format!("{}{}", base.trim_end_matches('/'), s);
                                    appended.push((Some(joined), csym.clone()));
                                }
                            }
                            continue;
                        }
                    }
                    all_query_only = false;
                    saw_unknown = true;
                }
                if all_query_only {
                    // Appending `?k=v` / `&k=v` / `#hash` preserves the route path.
                } else if !appended.is_empty() && !saw_unknown {
                    if unconditional {
                        *current = appended;
                    } else {
                        current.extend(appended);
                    }
                } else if saw_unknown {
                    let marker = (Some(pano_contracts::escape::UNRESOLVED_PREFIX.to_owned()), None);
                    if unconditional {
                        *current = vec![marker];
                    } else {
                        current.push(marker);
                    }
                }
                continue;
            }
            self.apply_local_mutations(
                child,
                name,
                after_byte,
                before_byte,
                enclosing_block_ids,
                depth,
                current,
            );
        }
    }

    /// Resolve URLs returned by a same-file helper function (`const url = (id) => \`/api/x/${id}\``
    /// or `function url(id) { return ...; }`).
    fn same_file_url_helper_urls(
        &self,
        call_node: Node<'t>,
        fn_name: &str,
        depth: usize,
    ) -> Vec<(Option<String>, Option<String>)> {
        if depth > 4 || !is_plain_name(fn_name) {
            return Vec::new();
        }
        let mut search_scopes = Vec::new();
        let mut cur = call_node.parent();
        while let Some(p) = cur {
            if p.kind() == "statement_block" {
                search_scopes.push(p);
            }
            cur = p.parent();
        }
        search_scopes.push(self.root);

        let mut fn_node: Option<Node<'t>> = None;
        'find: for scope in search_scopes {
            let mut walk = scope.walk();
            for child in scope.named_children(&mut walk) {
                let stmt = if child.kind() == "export_statement" {
                    child.child_by_field_name("declaration").unwrap_or(child)
                } else {
                    child
                };
                if stmt.kind() == "function_declaration"
                    && stmt
                        .child_by_field_name("name")
                        .is_some_and(|n| self.text(n).trim() == fn_name)
                {
                    fn_node = Some(stmt);
                    break 'find;
                }
                if matches!(stmt.kind(), "lexical_declaration" | "variable_declaration") {
                    let mut sw = stmt.walk();
                    for decl in stmt.named_children(&mut sw) {
                        if decl.kind() == "variable_declarator"
                            && decl
                                .child_by_field_name("name")
                                .is_some_and(|n| self.text(n).trim() == fn_name)
                            && let Some(val) = decl.child_by_field_name("value").map(unwrap_expression)
                            && matches!(
                                val.kind(),
                                "arrow_function" | "function_expression" | "function"
                            )
                        {
                            fn_node = Some(val);
                            break 'find;
                        }
                    }
                }
            }
        }
        let Some(helper) = fn_node else {
            return Vec::new();
        };
        let Some(body) = helper.child_by_field_name("body") else {
            return Vec::new();
        };
        if body.kind() != "statement_block" {
            return self.client_urls_depth(body, depth + 1);
        }
        let mut out = Vec::new();
        let mut stack = vec![body];
        while let Some(cur_node) = stack.pop() {
            if cur_node.kind() == "return_statement" {
                if let Some(expr) = cur_node.named_child(0) {
                    out.extend(self.client_urls_depth(expr, depth + 1));
                }
                continue;
            }
            let mut walk = cur_node.walk();
            for ch in cur_node.named_children(&mut walk) {
                if !is_js_function(ch.kind()) {
                    stack.push(ch);
                }
            }
        }
        out
    }

    fn resolve_symbol_alias(&self, sym: &str) -> String {
        let mut cur = sym;
        for _ in 0..4 {
            match self.url_symbol_aliases.get(cur) {
                Some(next) if next != cur => cur = next.as_str(),
                _ => break,
            }
        }
        cur.to_owned()
    }

    /// Extract the inline base URL / prefix symbol from `axios.create({ baseURL })` /
    /// `ky.create({ prefixUrl })` / `got.extend({ prefixUrl })` when used directly as a chained
    /// receiver (`axios.create({ baseURL: '/api' }).get(...)`). Returns `None` for any other
    /// call expression so non-HTTP `foo().get(k)` calls are ignored.
    fn inline_client_create_base(
        &self,
        recv_node: Node<'t>,
    ) -> Option<(Option<String>, Option<String>)> {
        let call = unwrap_expression(recv_node);
        if call.kind() != "call_expression" {
            return None;
        }
        let func = unwrap_expression(call.child_by_field_name("function")?);
        if func.kind() != "member_expression" {
            return None;
        }
        let lib = self.text(func.child_by_field_name("object")?).trim();
        let method = self.text(func.child_by_field_name("property")?).trim();
        if !matches!(lib, "axios" | "ky" | "got" | "ofetch" | "$fetch")
            || !matches!(method, "create" | "extend")
        {
            return None;
        }
        let Some(args) = call.child_by_field_name("arguments") else {
            return Some((Some(String::new()), None));
        };
        let mut aw = args.walk();
        for arg in args.named_children(&mut aw) {
            let obj = unwrap_expression(arg);
            if obj.kind() != "object" {
                continue;
            }
            let mut ow = obj.walk();
            for field in obj.named_children(&mut ow) {
                if field.kind() != "pair" {
                    continue;
                }
                let key = field
                    .child_by_field_name("key")
                    .map(|k| self.text(k).trim());
                let key = key.map(|k| unquote(k).unwrap_or(k));
                if matches!(key, Some("baseURL" | "prefixUrl" | "baseUrl"))
                    && let Some(val) = field.child_by_field_name("value")
                {
                    if let Some(p) = self
                        .eval_url_expr(val, &self.url_defs)
                        .or_else(|| self.literal(val))
                    {
                        return Some((Some(p), None));
                    }
                    if let Some(sym) = self.constant_name(val) {
                        let head = sym.split('.').next().unwrap_or(&sym);
                        if !self.is_locally_shadowed(val, head) {
                            return Some((None, Some(self.resolve_symbol_alias(&sym))));
                        }
                    }
                    return Some((
                        Some(pano_contracts::escape::UNRESOLVED_PREFIX.to_owned()),
                        None,
                    ));
                }
            }
        }
        Some((Some(String::new()), None))
    }

    /// Expand same-file thin HTTP wrapper functions (`const request = (p) => fetch('/api' + p)`)
    /// and record cross-file wrapper mounts/calls so calls like `request(\`/things/${id}\`)` link
    /// to the server route without leaving an uninstantiated `/api{p1}` orphan on the wrapper.
    fn expand_http_wrappers(&self, language: &str, out: &mut Collected) {
        if language == "python" {
            self.expand_python_http_wrappers(out);
            return;
        }
        if !matches!(language, "typescript" | "tsx" | "javascript" | "jsx") {
            return;
        }
        #[derive(Clone)]
        struct HttpWrapper {
            fixed_prefix: String,
            prefix_symbol: Option<String>,
            default_method: String,
            url_param_idx: usize,
            method_param_idx: Option<usize>,
            opts_param_idx: Option<usize>,
        }

        // 1. Collect imported plain identifiers, namespace imports, and CJS `require(...)` bindings.
        let mut imported_fns: HashSet<String> = HashSet::new();
        let mut ns_imports: HashSet<String> = HashSet::new();
        {
            let mut rw = self.root.walk();
            for child in self.root.named_children(&mut rw) {
                match child.kind() {
                    "import_statement" => {
                        let mut st = vec![child];
                        while let Some(n) = st.pop() {
                            match n.kind() {
                                "import_specifier" => {
                                    let local = n
                                        .child_by_field_name("alias")
                                        .or_else(|| n.child_by_field_name("name"));
                                    if let Some(id) = local {
                                        let t = self.text(id).trim();
                                        if is_plain_name(t) && !is_client_library(t) {
                                            imported_fns.insert(t.to_owned());
                                        }
                                    }
                                }
                                "namespace_import" => {
                                    let mut nw = n.walk();
                                    for c in n.named_children(&mut nw) {
                                        if c.kind() == "identifier" {
                                            let t = self.text(c).trim();
                                            if is_plain_name(t) && !is_client_library(t) {
                                                ns_imports.insert(t.to_owned());
                                            }
                                        }
                                    }
                                }
                                "import_clause" => {
                                    let mut iw = n.walk();
                                    for c in n.named_children(&mut iw) {
                                        if c.kind() == "identifier" {
                                            let t = self.text(c).trim();
                                            if is_plain_name(t) && !is_client_library(t) {
                                                imported_fns.insert(t.to_owned());
                                            }
                                        } else {
                                            st.push(c);
                                        }
                                    }
                                }
                                _ => {
                                    let mut iw = n.walk();
                                    st.extend(n.named_children(&mut iw));
                                }
                            }
                        }
                    }
                    "lexical_declaration" | "variable_declaration" => {
                        let mut vw = child.walk();
                        for decl in child.named_children(&mut vw) {
                            if decl.kind() != "variable_declarator" {
                                continue;
                            }
                            let (Some(lhs), Some(val)) = (
                                decl.child_by_field_name("name"),
                                decl.child_by_field_name("value"),
                            ) else {
                                continue;
                            };
                            let val = unwrap_expression(val);
                            let is_req = val.kind() == "call_expression"
                                && val
                                    .child_by_field_name("function")
                                    .is_some_and(|f| self.text(f).trim() == "require");
                            if !is_req {
                                continue;
                            }
                            match lhs.kind() {
                                "identifier" => {
                                    let t = self.text(lhs).trim();
                                    if is_plain_name(t) && !is_client_library(t) {
                                        imported_fns.insert(t.to_owned());
                                        ns_imports.insert(t.to_owned());
                                    }
                                }
                                "object_pattern" => {
                                    let mut pw = lhs.walk();
                                    for p in lhs.named_children(&mut pw) {
                                        let id = match p.kind() {
                                            "shorthand_property_identifier_pattern" => Some(p),
                                            "pair_pattern" => p.child_by_field_name("value"),
                                            _ => None,
                                        };
                                        if let Some(id) = id {
                                            let t = self.text(id).trim();
                                            if is_plain_name(t) && !is_client_library(t) {
                                                imported_fns.insert(t.to_owned());
                                            }
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        // 2. Discover thin HTTP wrapper definitions in this file (plain functions, `const`
        //    arrows, class/object methods, arrow/private fields, anonymous default exports, CJS
        //    `module.exports` / `exports.*`) in a 2-pass fixpoint so wrappers calling other
        //    local wrappers inherit their prefix and default method.
        let mut wrappers: HashMap<String, HttpWrapper> = HashMap::new();
        let mut method_wrappers: HashMap<(String, String), HttpWrapper> = HashMap::new();
        let mut this_wrappers: HashMap<String, HttpWrapper> = HashMap::new();
        let mut instance_of: HashMap<String, (String, bool, u32)> = HashMap::new();
        let mut class_super: HashMap<String, (String, bool, u32)> = HashMap::new();
        let mut field_types: HashMap<(Option<String>, String), String> = HashMap::new();
        let mut param_types: HashMap<String, String> = HashMap::new();
        let mut owner_mounts: HashMap<String, (String, Option<String>, u32)> = HashMap::new();
        let mut suppressed_lines: HashSet<u32> = HashSet::new();
        let mut fn_cands: Vec<(String, Node<'t>, Node<'t>, bool, u32)> = Vec::new();
        let mut method_cands: Vec<(Option<String>, String, Node<'t>, Node<'t>, bool, u32)> =
            Vec::new();
        let mut pending = vec![(self.root, true)];
        while let Some((node, top_level)) = pending.pop() {
            match node.kind() {
                "class_declaration" | "abstract_class_declaration" => {
                    if let Some(cname_n) = node.child_by_field_name("name") {
                        let cname = self.text(cname_n).trim();
                        if is_plain_name(cname) {
                            let mut cw = node.walk();
                            for ch in node.named_children(&mut cw) {
                                if ch.kind() == "class_heritage" {
                                    let mut hw = ch.walk();
                                    for h in ch.named_children(&mut hw) {
                                        if h.kind() == "extends_clause"
                                            && let Some(sup_n) = h
                                                .child_by_field_name("value")
                                                .or_else(|| h.named_child(0))
                                        {
                                            let sup = self.text(unwrap_expression(sup_n)).trim();
                                            let sup = sup
                                                .split('<')
                                                .next()
                                                .unwrap_or(sup)
                                                .trim();
                                            if is_plain_name(sup) {
                                                class_super.insert(
                                                    cname.to_owned(),
                                                    (sup.to_owned(), top_level, self.line_of(node)),
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                "public_field_definition" | "field_definition" => {
                    if let Some(name_n) = node.child_by_field_name("name") {
                        let fname = self.text(name_n).trim();
                        let (owner, owner_top) = self.enclosing_object_or_class_owner(node);
                        if let Some(ty_n) = node.child_by_field_name("type")
                            && let Some(ty) = extract_simple_ts_type(self.text(ty_n))
                            && is_member_name(fname)
                        {
                            field_types.insert((owner.clone(), fname.to_owned()), ty);
                        }
                        if let Some(val_raw) = node.child_by_field_name("value")
                            && is_member_name(fname)
                        {
                            let val = unwrap_expression(val_raw);
                            if val.kind() == "new_expression"
                                && let Some(ctor) = val
                                    .child_by_field_name("constructor")
                                    .or_else(|| val.named_child(0))
                            {
                                let cname = self.text(unwrap_expression(ctor)).trim();
                                if is_plain_name(cname) {
                                    field_types
                                        .insert((owner.clone(), fname.to_owned()), cname.to_owned());
                                }
                            } else if matches!(val.kind(), "arrow_function" | "function_expression")
                                && let Some(body) = val.child_by_field_name("body")
                            {
                                method_cands.push((
                                    owner,
                                    fname.to_owned(),
                                    val,
                                    body,
                                    owner_top,
                                    self.line_of(node),
                                ));
                            }
                        }
                    }
                }
                "required_parameter" | "optional_parameter" => {
                    if let (Some(pat), Some(ty_n)) = (
                        node.child_by_field_name("pattern"),
                        node.child_by_field_name("type"),
                    ) && let Some(ty) = extract_simple_ts_type(self.text(ty_n))
                    {
                        let pname = self.text(pat).trim();
                        if is_plain_name(pname) {
                            param_types.entry(pname.to_owned()).or_insert_with(|| ty.clone());
                            let raw_param = self.text(node);
                            let is_prop_param = raw_param.contains("private ")
                                || raw_param.contains("public ")
                                || raw_param.contains("protected ")
                                || raw_param.contains("readonly ");
                            if is_prop_param {
                                let (owner, _) = self.enclosing_object_or_class_owner(node);
                                field_types.insert((owner, pname.to_owned()), ty);
                            }
                        }
                    }
                }
                "export_statement" => {
                    if self.text(node).trim_start().starts_with("export default")
                        && let Some(val_raw) = node
                            .child_by_field_name("value")
                            .or_else(|| node.named_child(0))
                    {
                        let val = unwrap_expression(val_raw);
                        if matches!(
                            val.kind(),
                            "function_declaration" | "function_expression" | "arrow_function"
                        ) && let Some(body) = val.child_by_field_name("body")
                        {
                            let wname = val
                                .child_by_field_name("name")
                                .map(|n| self.text(n).trim().to_owned())
                                .filter(|n| is_plain_name(n))
                                .unwrap_or_else(|| "default".to_owned());
                            if wname == "default" {
                                fn_cands.push((
                                    "default".to_owned(),
                                    val,
                                    body,
                                    true,
                                    self.line_of(node),
                                ));
                            }
                        }
                    }
                }
                "assignment_expression" => {
                    if let (Some(left), Some(right)) = (
                        node.child_by_field_name("left"),
                        node.child_by_field_name("right"),
                    ) {
                        let ltxt = self.text(left).trim();
                        let val = unwrap_expression(right);
                        if ltxt == "module.exports" {
                            if matches!(val.kind(), "arrow_function" | "function_expression")
                                && let Some(body) = val.child_by_field_name("body")
                            {
                                fn_cands.push((
                                    "default".to_owned(),
                                    val,
                                    body,
                                    true,
                                    self.line_of(node),
                                ));
                            } else if val.kind() == "object" {
                                let mut ow = val.walk();
                                for prop in val.named_children(&mut ow) {
                                    match prop.kind() {
                                        "method_definition" => {
                                            if let (Some(mn), Some(body)) = (
                                                prop.child_by_field_name("name"),
                                                prop.child_by_field_name("body"),
                                            ) {
                                                let mname = self.text(mn).trim();
                                                if is_plain_name(mname) {
                                                    fn_cands.push((
                                                        mname.to_owned(),
                                                        prop,
                                                        body,
                                                        true,
                                                        self.line_of(prop),
                                                    ));
                                                }
                                            }
                                        }
                                        "pair" => {
                                            if let (Some(kn), Some(pv)) = (
                                                prop.child_by_field_name("key"),
                                                prop.child_by_field_name("value"),
                                            ) {
                                                let mname = unquote(self.text(kn).trim())
                                                    .unwrap_or(self.text(kn).trim());
                                                let pv = unwrap_expression(pv);
                                                if is_plain_name(mname)
                                                    && matches!(
                                                        pv.kind(),
                                                        "arrow_function" | "function_expression"
                                                    )
                                                    && let Some(body) =
                                                        pv.child_by_field_name("body")
                                                {
                                                    fn_cands.push((
                                                        mname.to_owned(),
                                                        pv,
                                                        body,
                                                        true,
                                                        self.line_of(prop),
                                                    ));
                                                }
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        } else if let Some(mname) = ltxt
                            .strip_prefix("module.exports.")
                            .or_else(|| ltxt.strip_prefix("exports."))
                            && is_plain_name(mname)
                            && matches!(val.kind(), "arrow_function" | "function_expression")
                            && let Some(body) = val.child_by_field_name("body")
                        {
                            fn_cands.push((
                                mname.to_owned(),
                                val,
                                body,
                                true,
                                self.line_of(node),
                            ));
                        } else if let Some(fname) = ltxt.strip_prefix("this.")
                            && is_member_name(fname)
                            && val.kind() == "new_expression"
                            && let Some(ctor) = val
                                .child_by_field_name("constructor")
                                .or_else(|| val.named_child(0))
                        {
                            let cname = self.text(unwrap_expression(ctor)).trim();
                            if is_plain_name(cname) {
                                let (owner, _) = self.enclosing_object_or_class_owner(node);
                                field_types.insert((owner, fname.to_owned()), cname.to_owned());
                            }
                        }
                    }
                }
                "function_declaration" => {
                    if let (Some(name_n), Some(body)) = (
                        node.child_by_field_name("name"),
                        node.child_by_field_name("body"),
                    ) {
                        let name = self.text(name_n).trim();
                        if is_plain_name(name) {
                            fn_cands.push((
                                name.to_owned(),
                                node,
                                body,
                                top_level,
                                self.line_of(node),
                            ));
                        }
                    }
                }
                "variable_declarator" => {
                    let is_const = node
                        .parent()
                        .is_some_and(|p| self.text(p).trim_start().starts_with("const"));
                    if let (Some(name_n), Some(val)) = (
                        node.child_by_field_name("name"),
                        node.child_by_field_name("value"),
                    ) {
                        let val = unwrap_expression(val);
                        let name = self.text(name_n).trim();
                        if is_const
                            && is_plain_name(name)
                            && matches!(val.kind(), "arrow_function" | "function_expression")
                            && let Some(body) = val.child_by_field_name("body")
                        {
                            fn_cands.push((
                                name.to_owned(),
                                val,
                                body,
                                top_level,
                                self.line_of(node),
                            ));
                        } else if is_plain_name(name)
                            && val.kind() == "new_expression"
                            && let Some(ctor) = val
                                .child_by_field_name("constructor")
                                .or_else(|| val.named_child(0))
                        {
                            let cname = self.text(unwrap_expression(ctor)).trim();
                            if is_plain_name(cname) {
                                instance_of.insert(
                                    name.to_owned(),
                                    (cname.to_owned(), top_level, self.line_of(node)),
                                );
                            }
                        }
                    }
                }
                "method_definition" => {
                    if let (Some(name_n), Some(body)) = (
                        node.child_by_field_name("name"),
                        node.child_by_field_name("body"),
                    ) {
                        let mname = self.text(name_n).trim();
                        if is_member_name(mname) && mname != "constructor" {
                            let (owner, owner_top) = self.enclosing_object_or_class_owner(node);
                            method_cands.push((
                                owner,
                                mname.to_owned(),
                                node,
                                body,
                                owner_top,
                                self.line_of(node),
                            ));
                        }
                    }
                }
                "pair" => {
                    if let (Some(key_n), Some(val)) = (
                        node.child_by_field_name("key"),
                        node.child_by_field_name("value"),
                    ) {
                        let val = unwrap_expression(val);
                        let mname = unquote(self.text(key_n).trim())
                            .unwrap_or(self.text(key_n).trim());
                        if is_plain_name(mname)
                            && matches!(val.kind(), "arrow_function" | "function_expression")
                            && let Some(body) = val.child_by_field_name("body")
                        {
                            let (owner, owner_top) = self.enclosing_object_or_class_owner(node);
                            method_cands.push((
                                owner,
                                mname.to_owned(),
                                val,
                                body,
                                owner_top,
                                self.line_of(node),
                            ));
                        }
                    }
                }
                _ => {}
            }

            let next_top = top_level
                && matches!(
                    node.kind(),
                    "program" | "export_statement" | "lexical_declaration"
                );
            let mut walk = node.walk();
            for c in node.named_children(&mut walk) {
                pending.push((c, next_top));
            }
        }

        // 2-pass fixpoint over candidate functions and methods so a wrapper calling another
        // wrapper (`w2(p) { return w1(p); }` or `this.#req(p)`) inherits its prefix & verb.
        let mut emitted_fn_mounts: HashSet<String> = HashSet::new();
        for _ in 0..3 {
            let mut progressed = false;
            let known_wrappers: KnownWrapperMap =
                wrappers
                    .iter()
                    .map(|(k, w)| {
                        (
                            k.clone(),
                            (
                                w.fixed_prefix.clone(),
                                w.prefix_symbol.clone(),
                                w.default_method.clone(),
                                w.url_param_idx,
                                w.method_param_idx,
                            ),
                        )
                    })
                    .collect();
            let known_this: KnownWrapperMap =
                this_wrappers
                    .iter()
                    .map(|(k, w)| {
                        (
                            k.clone(),
                            (
                                w.fixed_prefix.clone(),
                                w.prefix_symbol.clone(),
                                w.default_method.clone(),
                                w.url_param_idx,
                                w.method_param_idx,
                            ),
                        )
                    })
                    .collect();

            for &(ref wname, fn_node, body, is_top, wline) in &fn_cands {
                if wrappers.contains_key(wname) {
                    continue;
                }
                let params = self.extract_simple_param_names(fn_node);
                if (1..=3).contains(&params.len())
                    && let Some(WrapperBodyInfo {
                        fixed_prefix,
                        prefix_symbol,
                        default_method,
                        url_param_idx,
                        method_param_idx,
                        opts_param_idx,
                        inner_lines,
                    }) = self.inspect_wrapper_body(body, &params, &known_wrappers, &known_this)
                {
                    suppressed_lines.extend(inner_lines);
                    if is_top && emitted_fn_mounts.insert(wname.clone()) {
                        out.mounts.push(RouterMount {
                            pack_id: "http-clients".to_owned(),
                            rule_id: "http-wrapper".to_owned(),
                            owner: None,
                            owner_scope: None,
                            target: wname.clone(),
                            target_is_module: false,
                            prefix: fixed_prefix.clone(),
                            prefix_symbol: prefix_symbol.clone(),
                            default_method: Some(default_method.clone()),
                            line: wline,
                        });
                    }
                    wrappers.insert(
                        wname.clone(),
                        HttpWrapper {
                            fixed_prefix,
                            prefix_symbol,
                            default_method,
                            url_param_idx,
                            method_param_idx,
                            opts_param_idx,
                        },
                    );
                    progressed = true;
                }
            }

            for &(ref owner_opt, ref mname, fn_node, body, owner_top, mline) in &method_cands {
                let already = match owner_opt {
                    Some(o) => method_wrappers.contains_key(&(o.clone(), mname.clone())),
                    None => this_wrappers.contains_key(mname),
                };
                if already {
                    continue;
                }
                let params = self.extract_simple_param_names(fn_node);
                if (1..=3).contains(&params.len())
                    && let Some(WrapperBodyInfo {
                        fixed_prefix,
                        prefix_symbol,
                        default_method,
                        url_param_idx,
                        method_param_idx,
                        opts_param_idx,
                        inner_lines,
                    }) = self.inspect_wrapper_body(body, &params, &known_wrappers, &known_this)
                {
                    suppressed_lines.extend(inner_lines);
                    let w = HttpWrapper {
                        fixed_prefix: fixed_prefix.clone(),
                        prefix_symbol: prefix_symbol.clone(),
                        default_method,
                        url_param_idx,
                        method_param_idx,
                        opts_param_idx,
                    };
                    if let Some(owner) = owner_opt {
                        if owner_top {
                            owner_mounts
                                .entry(owner.clone())
                                .or_insert((fixed_prefix, prefix_symbol, mline));
                        }
                        method_wrappers.insert((owner.clone(), mname.clone()), w.clone());
                    }
                    this_wrappers.insert(mname.clone(), w);
                    progressed = true;
                }
            }

            if !progressed {
                break;
            }
        }

        // Propagate local `owner_mounts` across same-file class inheritance (`class Api extends Base`).
        for _ in 0..4 {
            let mut added_any = false;
            for (sub, (sup, is_top, line)) in &class_super {
                if *is_top
                    && !owner_mounts.contains_key(sub)
                    && let Some((prefix, prefix_symbol, _)) = owner_mounts.get(sup).cloned()
                {
                    owner_mounts.insert(sub.clone(), (prefix, prefix_symbol, *line));
                    added_any = true;
                }
            }
            if !added_any {
                break;
            }
        }

        // Emit cross-file `RouterMount` entries for exported wrapper classes/objects, subclasses
        // extending an imported base class, and top-level `export const client = new ApiClient()`.
        for (owner, (prefix, prefix_symbol, line)) in &owner_mounts {
            out.mounts.push(RouterMount {
                pack_id: "http-clients".to_owned(),
                rule_id: "http-wrapper".to_owned(),
                owner: None,
                owner_scope: None,
                target: owner.clone(),
                target_is_module: false,
                prefix: prefix.clone(),
                prefix_symbol: prefix_symbol.clone(),
                default_method: None,
                line: *line,
            });
        }
        let mut delegated_classes: HashSet<String> = HashSet::new();
        for (sub, (sup, is_top, line)) in &class_super {
            if *is_top && !owner_mounts.contains_key(sub) {
                delegated_classes.insert(sub.clone());
                out.mounts.push(RouterMount {
                    pack_id: "http-clients".to_owned(),
                    rule_id: "http-wrapper".to_owned(),
                    owner: Some(sub.clone()),
                    owner_scope: None,
                    target: sup.clone(),
                    target_is_module: false,
                    prefix: String::new(),
                    prefix_symbol: None,
                    default_method: None,
                    line: *line,
                });
            }
        }
        for (inst, (cls, is_top, line)) in &instance_of {
            if *is_top {
                if let Some((prefix, prefix_symbol, _)) = owner_mounts.get(cls) {
                    out.mounts.push(RouterMount {
                        pack_id: "http-clients".to_owned(),
                        rule_id: "http-wrapper".to_owned(),
                        owner: None,
                        owner_scope: None,
                        target: inst.clone(),
                        target_is_module: false,
                        prefix: prefix.clone(),
                        prefix_symbol: prefix_symbol.clone(),
                        default_method: None,
                        line: *line,
                    });
                } else if imported_fns.contains(cls) || delegated_classes.contains(cls) {
                    out.mounts.push(RouterMount {
                        pack_id: "http-clients".to_owned(),
                        rule_id: "http-wrapper".to_owned(),
                        owner: Some(inst.clone()),
                        owner_scope: None,
                        target: cls.clone(),
                        target_is_module: false,
                        prefix: String::new(),
                        prefix_symbol: None,
                        default_method: None,
                        line: *line,
                    });
                }
            }
        }

        if !suppressed_lines.is_empty() {
            out.client_calls
                .retain(|c| !suppressed_lines.contains(&c.line));
            out.suppressed_call_lines.extend(suppressed_lines);
        }

        if wrappers.is_empty()
            && method_wrappers.is_empty()
            && this_wrappers.is_empty()
            && imported_fns.is_empty()
            && ns_imports.is_empty()
            && class_super.is_empty()
            && field_types.is_empty()
        {
            return;
        }

        // Helper: extract `(url, prefix_sym, opt_method)` from either a direct URL expression or
        // an options object literal `{ url: '/api/items', method: 'POST' }` / `{ path: '...' }`.
        let extract_arg_url_and_method =
            |arg: Node<'t>| -> (Option<String>, Option<String>, Option<String>) {
                let u = unwrap_expression(arg);
                if u.kind() == "object" {
                    let mut found_url = None;
                    let mut found_sym = None;
                    let mut found_method = None;
                    let mut ow = u.walk();
                    for ch in u.named_children(&mut ow) {
                        if ch.kind() == "pair"
                            && let (Some(k), Some(v)) = (
                                ch.child_by_field_name("key"),
                                ch.child_by_field_name("value"),
                            )
                        {
                            let key = unquote(self.text(k).trim()).unwrap_or(self.text(k).trim());
                            if matches!(key, "url" | "path" | "endpoint" | "uri") {
                                let (su, ss) = self.client_url(v);
                                if su.is_some() {
                                    found_url = su;
                                    found_sym = ss;
                                }
                            } else if key == "method" {
                                if let Some(lit) = self.literal(v) {
                                    found_method = http_verb(&lit);
                                }
                            }
                        }
                    }
                    return (found_url, found_sym, found_method);
                }
                let (su, ss) = self.client_url(arg);
                (su, ss, None)
            };

        // Helper for cross-file wrapper calls (`req('/api/items')`, `req('POST', '/api/items')`,
        // `req({ url: '/api/items', method: 'POST' })`).
        let extract_imported_call =
            |args: Node<'t>, prop_hint: Option<&str>| -> Option<(String, Option<String>, String)> {
                let arg0 = args.named_child(0)?;
                // Case 1: `req('POST', '/api/items')` — first arg is an HTTP verb literal.
                if let Some(lit0) = self.literal(arg0)
                    && let Some(verb0) = http_verb(&lit0)
                    && let Some(arg1) = args.named_child(1)
                {
                    let (sub_url, sub_sym, _) = extract_arg_url_and_method(arg1);
                    if let Some(u) = sub_url
                        && u.starts_with('/')
                        && is_http_target(&u)
                    {
                        return Some((u, sub_sym, verb0));
                    }
                }
                // Case 2: `req('/api/items', opts?)` or `req({ url: '/api/items', method: 'POST' })`.
                let (sub_url, sub_sym, obj_method) = extract_arg_url_and_method(arg0);
                let u = sub_url?;
                if !u.starts_with('/') || !is_http_target(&u) {
                    return None;
                }
                let method = obj_method
                    .or_else(|| prop_hint.and_then(http_verb))
                    .or_else(|| {
                        args.named_child(1)
                            .and_then(|oa| self.explicit_options_method(oa))
                    })
                    .unwrap_or_default();
                Some((u, sub_sym, method))
            };

        // 3. Emit client calls for invocations of local wrappers, method wrappers, and imported
        //    wrapper candidates.
        let emit_local_wrapper_call =
            |w: &HttpWrapper,
             args: Node<'t>,
             node: Node<'t>,
             out: &mut Collected| {
                let Some(target_arg) = args.named_child(w.url_param_idx) else {
                    return;
                };
                let (sub_url, sub_sym, obj_method) = extract_arg_url_and_method(target_arg);
                let Some(su) = sub_url else { return };
                let (url, prefix_symbol) = match (&w.prefix_symbol, sub_sym) {
                    (Some(wsym), None) => {
                        let joined = if w.fixed_prefix.is_empty() {
                            su
                        } else {
                            join_route_path(&w.fixed_prefix, &su)
                        };
                        (joined, Some(wsym.clone()))
                    }
                    (None, None) => {
                        let joined = if w.fixed_prefix.is_empty() {
                            su
                        } else {
                            join_route_path(&w.fixed_prefix, &su)
                        };
                        (joined, None)
                    }
                    (None, Some(ssym)) if w.fixed_prefix.is_empty() => (su, Some(ssym)),
                    _ => (
                        join_route_path(pano_contracts::escape::UNRESOLVED_PREFIX, &su),
                        None,
                    ),
                };
                let valid = if prefix_symbol.is_some() {
                    url.is_empty() || url.starts_with('/') || is_http_target(&url)
                } else {
                    is_http_target(&url)
                };
                if valid {
                    let method = w
                        .method_param_idx
                        .and_then(|idx| args.named_child(idx))
                        .and_then(|ma| self.literal(ma))
                        .and_then(|lit| http_verb(&lit))
                        .or(obj_method)
                        .or_else(|| {
                            w.opts_param_idx
                                .and_then(|idx| args.named_child(idx))
                                .map(|oa| self.options_method(oa))
                        })
                        .unwrap_or_else(|| w.default_method.clone());
                    out.client_calls.push(HttpClientCall {
                        pack_id: "http-clients".to_owned(),
                        rule_id: "http-wrapper".to_owned(),
                        method,
                        url,
                        prefix_symbol,
                        receiver: None,
                        confirmed: true,
                        enclosing_symbol: self.enclosing_function(node),
                        line: self.line_of(node),
                    });
                }
            };

        let mut stack = vec![self.root];
        while let Some(node) = stack.pop() {
            if node.kind() == "call_expression"
                && let (Some(func_raw), Some(args)) = (
                    node.child_by_field_name("function"),
                    node.child_by_field_name("arguments"),
                )
            {
                let mut callee = unwrap_expression(func_raw);
                if callee.kind() == "await_expression"
                    && let Some(inner) = callee.named_child(0)
                {
                    callee = unwrap_expression(inner);
                }
                if callee.kind() == "identifier" {
                    let fn_name = self.text(callee).trim();
                    if let Some(w) = wrappers.get(fn_name) {
                        emit_local_wrapper_call(w, args, node, out);
                    } else if fn_name == "axios"
                        && let Some(arg0) = args.named_child(0)
                        && unwrap_expression(arg0).kind() == "object"
                    {
                        let call_line = self.line_of(node);
                        if !out.client_calls.iter().any(|c| c.line == call_line && c.confirmed)
                            && let (Some(u), sub_sym, obj_method) = extract_arg_url_and_method(arg0)
                            && (sub_sym.is_some() || is_http_target(&u))
                        {
                            out.client_calls.push(HttpClientCall {
                                pack_id: "http-clients".to_owned(),
                                rule_id: "axios-config".to_owned(),
                                method: obj_method.unwrap_or_else(|| "GET".to_owned()),
                                url: u,
                                prefix_symbol: sub_sym,
                                receiver: None,
                                confirmed: true,
                                enclosing_symbol: self.enclosing_function(node),
                                line: call_line,
                            });
                        }
                    } else if imported_fns.contains(fn_name)
                        && !wrappers.contains_key(fn_name)
                        && let Some((u, sub_sym, method)) = extract_imported_call(args, None)
                    {
                        out.client_calls.push(HttpClientCall {
                            pack_id: "http-clients".to_owned(),
                            rule_id: "wrapper-call".to_owned(),
                            method,
                            url: u,
                            prefix_symbol: sub_sym,
                            receiver: Some(fn_name.to_owned()),
                            confirmed: false,
                            enclosing_symbol: self.enclosing_function(node),
                            line: self.line_of(node),
                        });
                    }
                } else if callee.kind() == "member_expression"
                    && let (Some(obj_raw), Some(prop_raw)) = (
                        callee.child_by_field_name("object"),
                        callee.child_by_field_name("property"),
                    )
                {
                    let obj = unwrap_expression(obj_raw);
                    let obj_name = self.text(obj).trim();
                    let prop_name = self.text(prop_raw).trim();
                    let lookup_class_method = |start_cls: &str, mname: &str| -> Option<&HttpWrapper> {
                        let mut cur = start_cls;
                        for _ in 0..5 {
                            if let Some(w) = method_wrappers.get(&(cur.to_owned(), mname.to_owned()))
                            {
                                return Some(w);
                            }
                            if let Some((sup, _, _)) = class_super.get(cur) {
                                cur = sup.as_str();
                            } else {
                                break;
                            }
                        }
                        None
                    };
                    let lookup_imported_ancestor = |start_cls: &str| -> Option<String> {
                        let mut cur = start_cls;
                        for _ in 0..5 {
                            if imported_fns.contains(cur) {
                                return Some(cur.to_owned());
                            }
                            if let Some((sup, _, _)) = class_super.get(cur) {
                                cur = sup.as_str();
                            } else {
                                break;
                            }
                        }
                        None
                    };

                    let mut resolved_cls_from_this_field: Option<String> = None;
                    if obj.kind() == "member_expression"
                        && let (Some(inner_obj), Some(inner_prop)) = (
                            obj.child_by_field_name("object"),
                            obj.child_by_field_name("property"),
                        )
                        && self.text(unwrap_expression(inner_obj)).trim() == "this"
                    {
                        let fname = self.text(inner_prop).trim();
                        let (enclosing_cls, _) = self.enclosing_object_or_class_owner(node);
                        resolved_cls_from_this_field = field_types
                            .get(&(enclosing_cls, fname.to_owned()))
                            .or_else(|| field_types.get(&(None, fname.to_owned())))
                            .or_else(|| param_types.get(fname))
                            .cloned();
                    }

                    let matched_local = if obj_name == "this" {
                        let (owner, _) = self.enclosing_object_or_class_owner(node);
                        owner
                            .as_deref()
                            .and_then(|o| lookup_class_method(o, prop_name))
                            .or_else(|| this_wrappers.get(prop_name))
                    } else if obj_name == "super" {
                        let (owner, _) = self.enclosing_object_or_class_owner(node);
                        owner
                            .as_deref()
                            .and_then(|o| class_super.get(o))
                            .and_then(|(sup, _, _)| lookup_class_method(sup, prop_name))
                    } else if let Some(ref fcls) = resolved_cls_from_this_field {
                        lookup_class_method(fcls, prop_name)
                    } else {
                        lookup_class_method(obj_name, prop_name).or_else(|| {
                            instance_of
                                .get(obj_name)
                                .map(|(cls, _, _)| cls.as_str())
                                .or_else(|| param_types.get(obj_name).map(String::as_str))
                                .and_then(|cls| lookup_class_method(cls, prop_name))
                        })
                    };
                    if let Some(w) = matched_local {
                        emit_local_wrapper_call(w, args, node, out);
                    } else {
                        let receiver_target = if obj_name == "this" {
                            let (owner, _) = self.enclosing_object_or_class_owner(node);
                            owner.as_deref().and_then(lookup_imported_ancestor)
                        } else if obj_name == "super" {
                            let (owner, _) = self.enclosing_object_or_class_owner(node);
                            owner
                                .as_deref()
                                .and_then(|o| class_super.get(o))
                                .and_then(|(sup, _, _)| lookup_imported_ancestor(sup))
                        } else if let Some(ref fcls) = resolved_cls_from_this_field {
                            lookup_imported_ancestor(fcls)
                        } else if ns_imports.contains(obj_name) && is_plain_name(prop_name) {
                            Some(format!("{obj_name}.{prop_name}"))
                        } else if is_plain_name(obj_name)
                            && !is_client_library(obj_name)
                            && !self.http_client_vars.contains(obj_name)
                        {
                            if imported_fns.contains(obj_name) {
                                Some(obj_name.to_owned())
                            } else {
                                instance_of
                                    .get(obj_name)
                                    .map(|(cls, _, _)| cls.as_str())
                                    .or_else(|| param_types.get(obj_name).map(String::as_str))
                                    .and_then(lookup_imported_ancestor)
                            }
                        } else {
                            None
                        };
                        if let Some(recv) = receiver_target
                            && let Some((u, sub_sym, method)) =
                                extract_imported_call(args, Some(prop_name))
                        {
                            out.client_calls.push(HttpClientCall {
                                pack_id: "http-clients".to_owned(),
                                rule_id: "wrapper-call".to_owned(),
                                method,
                                url: u,
                                prefix_symbol: sub_sym,
                                receiver: Some(recv),
                                confirmed: false,
                                enclosing_symbol: self.enclosing_function(node),
                                line: self.line_of(node),
                            });
                        }
                    }
                }
            }
            let mut walk = node.walk();
            for c in node.named_children(&mut walk) {
                stack.push(c);
            }
        }
    }

    /// Discover Python thin HTTP wrapper functions and class methods (`def req(p): return
    /// requests.get(p)`, `class Api: def req(self, p): ...`, `class Sub(Base): ...`) and expand
    /// same-file and cross-file wrapper calls (`req('/api/items')`, `self.req(...)`, `api.req(...)`).
    fn expand_python_http_wrappers(&self, out: &mut Collected) {
        struct PyHttpWrapper {
            fixed_prefix: String,
            prefix_symbol: Option<String>,
            default_method: String,
            url_param_idx: usize,
            method_param_idx: Option<usize>,
        }

        // 1. Collect imported identifiers for cross-file wrapper/class calls.
        let mut imported_fns: HashSet<String> = HashSet::new();
        {
            let mut rw = self.root.walk();
            for child in self.root.named_children(&mut rw) {
                if !matches!(child.kind(), "import_from_statement" | "import_statement") {
                    continue;
                }
                let mut st = vec![child];
                while let Some(n) = st.pop() {
                    match n.kind() {
                        "aliased_import" => {
                            if let Some(alias) = n.child_by_field_name("alias") {
                                let t = self.text(alias).trim();
                                if is_plain_name(t) && !is_client_library(t) {
                                    imported_fns.insert(t.to_owned());
                                }
                            }
                        }
                        "dotted_name" => {
                            if n.parent().is_some_and(|p| {
                                p.kind() == "import_from_statement"
                                    && p.child_by_field_name("module_name")
                                        .is_none_or(|m| m.id() != n.id())
                            }) || n.parent().is_some_and(|p| p.kind() == "import_statement")
                            {
                                let t = self.text(n).trim();
                                if let Some(head) = t.split('.').next()
                                    && is_plain_name(head)
                                    && !is_client_library(head)
                                {
                                    imported_fns.insert(head.to_owned());
                                }
                            }
                        }
                        _ => {
                            let mut iw = n.walk();
                            st.extend(n.named_children(&mut iw));
                        }
                    }
                }
            }
        }

        // 2. Discover Python wrapper functions, class methods, class inheritance, and `api = Api()`.
        let mut wrappers: HashMap<String, PyHttpWrapper> = HashMap::new();
        let mut method_wrappers: HashMap<(String, String), PyHttpWrapper> = HashMap::new();
        let mut self_wrappers: HashMap<String, PyHttpWrapper> = HashMap::new();
        let mut class_super: HashMap<String, (String, bool, u32)> = HashMap::new();
        let mut instance_of: HashMap<String, (String, bool, u32)> = HashMap::new();
        let mut owner_mounts: HashMap<String, (String, Option<String>, u32)> = HashMap::new();
        let mut suppressed_lines: HashSet<u32> = HashSet::new();

        let py_enclosing_class = |node: Node<'t>| -> (Option<String>, bool) {
            let mut cur = node.parent();
            while let Some(p) = cur {
                if p.kind() == "class_definition" {
                    let name = p
                        .child_by_field_name("name")
                        .map(|n| self.text(n).trim().to_owned())
                        .filter(|n| is_plain_name(n));
                    let is_top = p
                        .parent()
                        .is_some_and(|gp| matches!(gp.kind(), "module" | "decorated_definition"));
                    return (name, is_top);
                }
                cur = p.parent();
            }
            (None, false)
        };

        let mut pending = vec![(self.root, true)];
        while let Some((node, top_level)) = pending.pop() {
            match node.kind() {
                "class_definition" => {
                    if let Some(cname_n) = node.child_by_field_name("name") {
                        let cname = self.text(cname_n).trim();
                        if is_plain_name(cname)
                            && let Some(supers) = node.child_by_field_name("superclasses")
                            && let Some(first_sup) = supers.named_child(0)
                        {
                            let sup = self.text(first_sup).trim();
                            if is_plain_name(sup) {
                                class_super.insert(
                                    cname.to_owned(),
                                    (sup.to_owned(), top_level, self.line_of(node)),
                                );
                            }
                        }
                    }
                }
                "assignment" => {
                    if let (Some(left), Some(right)) = (
                        node.child_by_field_name("left"),
                        node.child_by_field_name("right"),
                    ) && left.kind() == "identifier"
                        && right.kind() == "call"
                        && let Some(fn_n) = right.child_by_field_name("function")
                    {
                        let lname = self.text(left).trim();
                        let cname = self.text(fn_n).trim();
                        if is_plain_name(lname)
                            && is_plain_name(cname)
                            && cname.starts_with(|c: char| c.is_ascii_uppercase())
                        {
                            instance_of.insert(
                                lname.to_owned(),
                                (cname.to_owned(), top_level, self.line_of(node)),
                            );
                        }
                    }
                }
                "function_definition" => {
                    if let (Some(name_n), Some(params_n), Some(body)) = (
                        node.child_by_field_name("name"),
                        node.child_by_field_name("parameters"),
                        node.child_by_field_name("body"),
                    ) {
                        let fn_name = self.text(name_n).trim();
                        if is_plain_name(fn_name) && fn_name != "__init__" {
                            let mut pnames = Vec::new();
                            let mut pw = params_n.walk();
                            for p in params_n.named_children(&mut pw) {
                                let pid = match p.kind() {
                                    "identifier" => Some(p),
                                    "typed_parameter" | "default_parameter"
                                    | "typed_default_parameter" => p.named_child(0),
                                    _ => None,
                                };
                                if let Some(id) = pid
                                    && id.kind() == "identifier"
                                {
                                    let t = self.text(id).trim();
                                    if is_plain_name(t) {
                                        pnames.push(t.to_owned());
                                    }
                                }
                            }
                            let (cls_owner, cls_top) = py_enclosing_class(node);
                            let effective_params: Vec<String> = if cls_owner.is_some()
                                && pnames.first().is_some_and(|p| p == "self" || p == "cls")
                            {
                                pnames[1..].to_vec()
                            } else {
                                pnames
                            };
                            if !effective_params.is_empty()
                                && let Some(PyWrapperBody {
                                    url_param_idx,
                                    method_param_idx,
                                    prefix,
                                    prefix_sym,
                                    method,
                                    inner_lines,
                                }) = self.inspect_python_wrapper_body(body, &effective_params)
                            {
                                suppressed_lines.extend(inner_lines);
                                let wline = self.line_of(node);
                                if let Some(ref owner) = cls_owner {
                                    if cls_top {
                                        owner_mounts.entry(owner.clone()).or_insert((
                                            prefix.clone(),
                                            prefix_sym.clone(),
                                            wline,
                                        ));
                                    }
                                    method_wrappers.insert(
                                        (owner.clone(), fn_name.to_owned()),
                                        PyHttpWrapper {
                                            fixed_prefix: prefix.clone(),
                                            prefix_symbol: prefix_sym.clone(),
                                            default_method: method.clone(),
                                            url_param_idx,
                                            method_param_idx,
                                        },
                                    );
                                    self_wrappers.insert(
                                        fn_name.to_owned(),
                                        PyHttpWrapper {
                                            fixed_prefix: prefix,
                                            prefix_symbol: prefix_sym,
                                            default_method: method,
                                            url_param_idx,
                                            method_param_idx,
                                        },
                                    );
                                } else {
                                    if top_level {
                                        out.mounts.push(RouterMount {
                                            pack_id: "http-clients".to_owned(),
                                            rule_id: "http-wrapper".to_owned(),
                                            owner: None,
                                            owner_scope: None,
                                            target: fn_name.to_owned(),
                                            target_is_module: false,
                                            prefix: prefix.clone(),
                                            prefix_symbol: prefix_sym.clone(),
                                            default_method: Some(method.clone()),
                                            line: wline,
                                        });
                                    }
                                    wrappers.insert(
                                        fn_name.to_owned(),
                                        PyHttpWrapper {
                                            fixed_prefix: prefix,
                                            prefix_symbol: prefix_sym,
                                            default_method: method,
                                            url_param_idx,
                                            method_param_idx,
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            let next_top = top_level
                && matches!(
                    node.kind(),
                    "module" | "decorated_definition" | "expression_statement"
                );
            let mut walk = node.walk();
            for c in node.named_children(&mut walk) {
                pending.push((c, next_top));
            }
        }

        for _ in 0..4 {
            let mut added_any = false;
            for (sub, (sup, is_top, line)) in &class_super {
                if *is_top
                    && !owner_mounts.contains_key(sub)
                    && let Some((prefix, prefix_sym, _)) = owner_mounts.get(sup).cloned()
                {
                    owner_mounts.insert(sub.clone(), (prefix, prefix_sym, *line));
                    added_any = true;
                }
            }
            if !added_any {
                break;
            }
        }
        for (owner, (prefix, prefix_sym, line)) in &owner_mounts {
            out.mounts.push(RouterMount {
                pack_id: "http-clients".to_owned(),
                rule_id: "http-wrapper".to_owned(),
                owner: None,
                owner_scope: None,
                target: owner.clone(),
                target_is_module: false,
                prefix: prefix.clone(),
                prefix_symbol: prefix_sym.clone(),
                default_method: None,
                line: *line,
            });
        }
        let mut delegated_classes: HashSet<String> = HashSet::new();
        for (sub, (sup, is_top, line)) in &class_super {
            if *is_top && !owner_mounts.contains_key(sub) {
                delegated_classes.insert(sub.clone());
                out.mounts.push(RouterMount {
                    pack_id: "http-clients".to_owned(),
                    rule_id: "http-wrapper".to_owned(),
                    owner: Some(sub.clone()),
                    owner_scope: None,
                    target: sup.clone(),
                    target_is_module: false,
                    prefix: String::new(),
                    prefix_symbol: None,
                    default_method: None,
                    line: *line,
                });
            }
        }
        for (inst, (cls, is_top, line)) in &instance_of {
            if *is_top {
                if let Some((prefix, prefix_sym, _)) = owner_mounts.get(cls) {
                    out.mounts.push(RouterMount {
                        pack_id: "http-clients".to_owned(),
                        rule_id: "http-wrapper".to_owned(),
                        owner: None,
                        owner_scope: None,
                        target: inst.clone(),
                        target_is_module: false,
                        prefix: prefix.clone(),
                        prefix_symbol: prefix_sym.clone(),
                        default_method: None,
                        line: *line,
                    });
                } else if imported_fns.contains(cls) || delegated_classes.contains(cls) {
                    out.mounts.push(RouterMount {
                        pack_id: "http-clients".to_owned(),
                        rule_id: "http-wrapper".to_owned(),
                        owner: Some(inst.clone()),
                        owner_scope: None,
                        target: cls.clone(),
                        target_is_module: false,
                        prefix: String::new(),
                        prefix_symbol: None,
                        default_method: None,
                        line: *line,
                    });
                }
            }
        }

        let suppressed_set: HashSet<u32> = suppressed_lines.iter().copied().collect();
        if !suppressed_lines.is_empty() {
            out.client_calls
                .retain(|c| !suppressed_set.contains(&c.line));
            out.suppressed_call_lines.extend(suppressed_lines);
        }

        // Emit `base_url=` mounts discovered on Python HTTP client objects
        // (`requests.Session`, `httpx.Client`, `httpx.AsyncClient`, `aiohttp.ClientSession`,
        // `TestClient`). Cross-file lookup in `MountGraph::exported` requires an explicit name
        // match on client maps, so intra-file `with ... as s:` sessions stay scoped while
        // still joining `base_url` onto relative calls like `s.get("orders")`.
        for (target, prefix, prefix_sym, line, _is_module_level) in &self.py_client_base_urls {
            out.mounts.push(RouterMount {
                pack_id: "http-clients".to_owned(),
                rule_id: "py-client-base".to_owned(),
                owner: None,
                owner_scope: None,
                target: target.clone(),
                target_is_module: false,
                prefix: prefix.clone(),
                prefix_symbol: prefix_sym.clone(),
                default_method: None,
                line: *line,
            });
        }

        if wrappers.is_empty()
            && method_wrappers.is_empty()
            && self_wrappers.is_empty()
            && imported_fns.is_empty()
            && self.http_client_vars.is_empty()
            && !self.source.contains(".request(")
            && !self.source.contains("Session(")
            && !self.source.contains("Client(")
            && !self.source.contains("ClientSession(")
            && !self.source.contains("AsyncClient(")
        {
            return;
        }
        let py_vars_with_base: HashSet<&str> = self
            .py_client_base_urls
            .iter()
            .map(|(target, _, _, _, _)| target.as_str())
            .collect();

        let emit_py_local = |w: &PyHttpWrapper, args: Node<'t>, node: Node<'t>, out: &mut Collected| {
            let Some(url_arg) = args
                .named_child(w.url_param_idx)
                .filter(|a| a.kind() != "keyword_argument")
                .or_else(|| self.py_named_arg(args, "path"))
                .or_else(|| self.py_named_arg(args, "url"))
            else {
                return;
            };
            let (sub_url, sub_sym) = self.client_url(url_arg);
            let Some(su) = sub_url else { return };
            let (url, prefix_symbol) = match (&w.prefix_symbol, sub_sym) {
                (Some(wsym), None) => (
                    if w.fixed_prefix.is_empty() {
                        su
                    } else {
                        join_route_path(&w.fixed_prefix, &su)
                    },
                    Some(wsym.clone()),
                ),
                (None, None) => (
                    if w.fixed_prefix.is_empty() {
                        su
                    } else {
                        join_route_path(&w.fixed_prefix, &su)
                    },
                    None,
                ),
                (None, Some(ssym)) if w.fixed_prefix.is_empty() => (su, Some(ssym)),
                _ => (
                    join_route_path(pano_contracts::escape::UNRESOLVED_PREFIX, &su),
                    None,
                ),
            };
            let valid = if prefix_symbol.is_some() {
                url.is_empty() || url.starts_with('/') || is_http_target(&url)
            } else {
                is_http_target(&url)
            };
            if valid {
                let method = w
                    .method_param_idx
                    .and_then(|idx| {
                        args.named_child(idx)
                            .filter(|a| a.kind() != "keyword_argument")
                            .or_else(|| self.py_named_arg(args, "method"))
                    })
                    .and_then(|ma| self.literal(ma))
                    .and_then(|lit| http_verb(&lit))
                    .unwrap_or_else(|| w.default_method.clone());
                out.client_calls.push(HttpClientCall {
                    pack_id: "http-clients".to_owned(),
                    rule_id: "http-wrapper".to_owned(),
                    method,
                    url,
                    prefix_symbol,
                    receiver: None,
                    confirmed: true,
                    enclosing_symbol: self.enclosing_function(node),
                    line: self.line_of(node),
                });
            }
        };

        let mut stack = vec![self.root];
        while let Some(node) = stack.pop() {
            if node.kind() == "call"
                && let (Some(func), Some(args)) = (
                    node.child_by_field_name("function"),
                    node.child_by_field_name("arguments"),
                )
            {
                if func.kind() == "identifier" {
                    let fn_name = self.text(func).trim();
                    if let Some(w) = wrappers.get(fn_name) {
                        emit_py_local(w, args, node, out);
                    } else if imported_fns.contains(fn_name)
                        && let Some(arg0) = args.named_child(0)
                    {
                        if let Some(lit0) = self.literal(arg0)
                            && let Some(verb0) = http_verb(&lit0)
                            && let Some(arg1) = args.named_child(1)
                        {
                            let (sub_url, sub_sym) = self.client_url(arg1);
                            if let Some(u) = sub_url
                                && u.starts_with('/')
                                && is_http_target(&u)
                            {
                                out.client_calls.push(HttpClientCall {
                                    pack_id: "http-clients".to_owned(),
                                    rule_id: "wrapper-call".to_owned(),
                                    method: verb0,
                                    url: u,
                                    prefix_symbol: sub_sym,
                                    receiver: Some(fn_name.to_owned()),
                                    confirmed: false,
                                    enclosing_symbol: self.enclosing_function(node),
                                    line: self.line_of(node),
                                });
                            }
                        } else {
                            let (sub_url, sub_sym) = self.client_url(arg0);
                            if let Some(u) = sub_url
                                && u.starts_with('/')
                                && is_http_target(&u)
                            {
                                let explicit_m = self
                                    .py_named_arg(args, "method")
                                    .and_then(|ma| self.literal(ma))
                                    .and_then(|lit| http_verb(&lit))
                                    .unwrap_or_default();
                                out.client_calls.push(HttpClientCall {
                                    pack_id: "http-clients".to_owned(),
                                    rule_id: "wrapper-call".to_owned(),
                                    method: explicit_m,
                                    url: u,
                                    prefix_symbol: sub_sym,
                                    receiver: Some(fn_name.to_owned()),
                                    confirmed: false,
                                    enclosing_symbol: self.enclosing_function(node),
                                    line: self.line_of(node),
                                });
                            }
                        }
                    }
                } else if func.kind() == "attribute"
                    && let (Some(obj), Some(attr)) = (
                        func.child_by_field_name("object"),
                        func.child_by_field_name("attribute"),
                    )
                {
                    let obj_name = self.text(obj).trim();
                    let attr_name = self.text(attr).trim();
                    let lookup_cls = |start_cls: &str, mname: &str| -> Option<&PyHttpWrapper> {
                        let mut cur = start_cls;
                        for _ in 0..5 {
                            if let Some(w) =
                                method_wrappers.get(&(cur.to_owned(), mname.to_owned()))
                            {
                                return Some(w);
                            }
                            if let Some((sup, _, _)) = class_super.get(cur) {
                                cur = sup.as_str();
                            } else {
                                break;
                            }
                        }
                        None
                    };
                    let lookup_imp = |start_cls: &str| -> Option<String> {
                        let mut cur = start_cls;
                        for _ in 0..5 {
                            if imported_fns.contains(cur) {
                                return Some(cur.to_owned());
                            }
                            if let Some((sup, _, _)) = class_super.get(cur) {
                                cur = sup.as_str();
                            } else {
                                break;
                            }
                        }
                        None
                    };
                    let matched_local = if obj_name == "self" || obj_name == "cls" {
                        let (owner, _) = py_enclosing_class(node);
                        owner
                            .as_deref()
                            .and_then(|o| lookup_cls(o, attr_name))
                            .or_else(|| self_wrappers.get(attr_name))
                    } else {
                        lookup_cls(obj_name, attr_name).or_else(|| {
                            instance_of
                                .get(obj_name)
                                .and_then(|(cls, _, _)| lookup_cls(cls, attr_name))
                        })
                    };
                    if let Some(w) = matched_local {
                        emit_py_local(w, args, node, out);
                    } else if let Some(verb_or_req) = if attr_name == "request" {
                        Some("REQUEST".to_owned())
                    } else {
                        http_verb(attr_name)
                    }
                        && (self.http_client_vars.contains(obj_name)
                            || (verb_or_req == "REQUEST"
                                && matches!(obj_name, "requests" | "httpx" | "aiohttp"))
                            || (obj.kind() == "call" && self.is_py_http_client_ctor(obj)))
                    {
                        let call_line = self.line_of(node);
                        let already_confirmed = suppressed_set.contains(&call_line)
                            || out
                                .client_calls
                                .iter()
                                .any(|c| c.line == call_line && c.confirmed);
                        if !already_confirmed {
                            let (method, url_arg_opt) = if verb_or_req == "REQUEST" {
                                self.extract_py_request_method_and_url(args)
                            } else {
                                let url_a = self.py_named_arg(args, "url").or_else(|| args.named_child(0));
                                (verb_or_req, url_a)
                            };
                            if let Some(url_arg) = url_arg_opt {
                                let (sub_url, sub_sym) = self.client_url(url_arg);
                                if let Some(raw_u) = sub_url {
                                    let inline_base = if obj.kind() == "call"
                                        && self.is_py_http_client_ctor(obj)
                                    {
                                        self.extract_py_base_url(obj)
                                    } else {
                                        None
                                    };
                                    let has_base = inline_base.is_some()
                                        || py_vars_with_base.contains(obj_name);
                                    let norm_u = if has_base
                                        && !raw_u.is_empty()
                                        && !raw_u.starts_with('/')
                                        && !raw_u.starts_with("http")
                                    {
                                        format!("/{raw_u}")
                                    } else {
                                        raw_u
                                    };
                                    let (final_url, final_sym, receiver) =
                                        if let Some((ibase, isym)) = inline_base {
                                            let joined = if ibase.is_empty() {
                                                norm_u
                                            } else {
                                                join_route_path(&ibase, &norm_u)
                                            };
                                            let sym = isym.or(sub_sym);
                                            (joined, sym, None)
                                        } else {
                                            let recv = if self.http_client_vars.contains(obj_name) {
                                                Some(obj_name.to_owned())
                                            } else {
                                                None
                                            };
                                            (norm_u, sub_sym, recv)
                                        };
                                    if final_sym.is_some()
                                        || is_http_target(&final_url)
                                        || final_url.starts_with('/')
                                    {
                                        out.client_calls.push(HttpClientCall {
                                            pack_id: "http-clients".to_owned(),
                                            rule_id: "py-client-object".to_owned(),
                                            method,
                                            url: final_url,
                                            prefix_symbol: final_sym,
                                            receiver,
                                            confirmed: true,
                                            enclosing_symbol: self.enclosing_function(node),
                                            line: call_line,
                                        });
                                    }
                                }
                            }
                        }
                    } else if let Some(arg0) = args.named_child(0) {
                        let receiver_target = if obj_name == "self" || obj_name == "cls" {
                            let (owner, _) = py_enclosing_class(node);
                            owner.as_deref().and_then(lookup_imp)
                        } else if is_plain_name(obj_name) && !is_client_library(obj_name) {
                            if imported_fns.contains(obj_name) {
                                Some(obj_name.to_owned())
                            } else {
                                instance_of
                                    .get(obj_name)
                                    .and_then(|(cls, _, _)| lookup_imp(cls))
                            }
                        } else {
                            None
                        };
                        if let Some(recv) = receiver_target {
                            let (sub_url, sub_sym) = self.client_url(arg0);
                            if let Some(u) = sub_url
                                && u.starts_with('/')
                                && is_http_target(&u)
                            {
                                let method =
                                    http_verb(attr_name).unwrap_or_else(|| "GET".to_owned());
                                out.client_calls.push(HttpClientCall {
                                    pack_id: "http-clients".to_owned(),
                                    rule_id: "wrapper-call".to_owned(),
                                    method,
                                    url: u,
                                    prefix_symbol: sub_sym,
                                    receiver: Some(recv),
                                    confirmed: false,
                                    enclosing_symbol: self.enclosing_function(node),
                                    line: self.line_of(node),
                                });
                            }
                        }
                    }
                }
            }
            let mut walk = node.walk();
            for c in node.named_children(&mut walk) {
                stack.push(c);
            }
        }
    }

    fn inspect_python_wrapper_body(
        &self,
        body: Node<'t>,
        params: &[String],
    ) -> Option<PyWrapperBody> {
        let mut stack = vec![body];
        while let Some(node) = stack.pop() {
            if node.id() != body.id() && node.kind() == "function_definition" {
                continue;
            }
            if node.kind() == "call"
                && let (Some(func), Some(args)) = (
                    node.child_by_field_name("function"),
                    node.child_by_field_name("arguments"),
                )
                && func.kind() == "attribute"
                && let (Some(obj), Some(attr)) = (
                    func.child_by_field_name("object"),
                    func.child_by_field_name("attribute"),
                )
                && let Some(verb_or_req) = if self.text(attr).trim() == "request" {
                    Some("REQUEST".to_owned())
                } else {
                    http_verb(self.text(attr).trim())
                }
            {
                let obj_txt = self.text(obj).trim();
                let obj_tail = obj_txt.rsplit('.').next().unwrap_or(obj_txt);
                let is_py_http = matches!(
                    obj_tail,
                    "requests" | "httpx" | "client" | "session" | "api_client" | "http" | "aiohttp"
                ) || self.http_client_vars.contains(obj_txt)
                    || (obj.kind() == "call" && self.is_py_http_client_ctor(obj));
                let (verb, url_arg_opt, method_arg_opt) = if verb_or_req == "REQUEST" {
                    let (v, u) = self.extract_py_request_method_and_url(args);
                    let m_arg = self
                        .py_named_arg(args, "method")
                        .or_else(|| args.named_child(0).filter(|a| a.kind() != "keyword_argument"));
                    (v, u, m_arg)
                } else {
                    (
                        verb_or_req,
                        self.py_named_arg(args, "url")
                            .or_else(|| args.named_child(0)),
                        None,
                    )
                };
                if is_py_http
                    && let Some(url_arg) = url_arg_opt
                    && let Some((url_param_idx, (prefix, prefix_sym))) = params
                        .iter()
                        .enumerate()
                        .find_map(|(idx, p)| self.wrapper_url_prefix(url_arg, p).map(|res| (idx, res)))
                {
                    let method_param_idx = method_arg_opt.and_then(|ma| {
                        let u = unwrap_expression(ma);
                        if u.kind() == "identifier" {
                            let mname = self.text(u).trim();
                            params
                                .iter()
                                .position(|p| p == mname)
                                .filter(|&idx| idx != url_param_idx)
                        } else {
                            None
                        }
                    });
                    let start_ln = self.line_of(node);
                    let end_ln = (node.end_position().row as u32 + 1).max(start_ln);
                    let mut lines: Vec<u32> = (start_ln..=end_ln).collect();
                    lines.push(self.line_of(func));
                    lines.sort_unstable();
                    lines.dedup();
                    return Some(PyWrapperBody {
                        url_param_idx,
                        method_param_idx,
                        prefix,
                        prefix_sym,
                        method: verb,
                        inner_lines: lines,
                    });
                }
            }
            let mut walk = node.walk();
            for c in node.named_children(&mut walk) {
                stack.push(c);
            }
        }
        None
    }

    /// Return the nearest enclosing class or `const <name> = { ... }` owner of `node` and whether
    /// that owner is declared at module top level.
    fn enclosing_object_or_class_owner(&self, node: Node<'t>) -> (Option<String>, bool) {
        let mut cur = node.parent();
        while let Some(p) = cur {
            match p.kind() {
                "class_declaration" | "abstract_class_declaration" => {
                    let name = p
                        .child_by_field_name("name")
                        .map(|n| self.text(n).trim().to_owned())
                        .filter(|n| is_plain_name(n));
                    let is_top = p.parent().is_some_and(|gp| {
                        matches!(gp.kind(), "program" | "export_statement")
                    });
                    return (name, is_top);
                }
                "variable_declarator" => {
                    let name = p
                        .child_by_field_name("name")
                        .map(|n| self.text(n).trim().to_owned())
                        .filter(|n| is_plain_name(n));
                    let is_top = p.parent().is_some_and(|gp| {
                        gp.kind() == "lexical_declaration"
                            && gp.parent().is_some_and(|ggp| {
                                matches!(ggp.kind(), "program" | "export_statement")
                            })
                    });
                    return (name, is_top);
                }
                _ => cur = p.parent(),
            }
        }
        (None, false)
    }

    fn collect_param_pattern_names(&self, pat: Node<'t>, out: &mut Vec<String>) {
        match pat.kind() {
            "identifier" | "shorthand_property_identifier_pattern" => {
                let t = self.text(pat).trim();
                if is_plain_name(t) && !out.iter().any(|x| x == t) {
                    out.push(t.to_owned());
                }
            }
            "assignment_pattern" | "object_assignment_pattern" => {
                if let Some(left) = pat.child_by_field_name("left") {
                    self.collect_param_pattern_names(left, out);
                }
            }
            "pair_pattern" => {
                if let Some(val) = pat.child_by_field_name("value") {
                    self.collect_param_pattern_names(val, out);
                }
            }
            "required_parameter" | "optional_parameter" => {
                if let Some(inner) = pat.child_by_field_name("pattern").or_else(|| pat.named_child(0))
                {
                    self.collect_param_pattern_names(inner, out);
                }
            }
            "object_pattern" | "rest_pattern" => {
                let mut w = pat.walk();
                for ch in pat.named_children(&mut w) {
                    self.collect_param_pattern_names(ch, out);
                }
            }
            _ => {}
        }
    }

    fn extract_simple_param_names(&self, fn_node: Node<'t>) -> Vec<Vec<String>> {
        let mut out = Vec::new();
        if let Some(single) = fn_node.child_by_field_name("parameter") {
            let mut slot = Vec::new();
            self.collect_param_pattern_names(single, &mut slot);
            out.push(slot);
            return out;
        }
        let Some(params) = fn_node.child_by_field_name("parameters") else {
            return out;
        };
        let mut walk = params.walk();
        for p in params.named_children(&mut walk) {
            let mut slot = Vec::new();
            self.collect_param_pattern_names(p, &mut slot);
            out.push(slot);
        }
        out
    }

    /// Inspect a wrapper function body for a thin HTTP call (or call to another local wrapper)
    /// whose URL flows from any parameter slot `params[i]` (directly, via destructuring
    /// `{ url, method }`, via prefix/template, or via `params[i].url` / `params[i].path`).
    fn inspect_wrapper_body(
        &self,
        body: Node<'t>,
        params: &[Vec<String>],
        known_wrappers: &KnownWrapperMap,
        known_this: &KnownWrapperMap,
    ) -> Option<WrapperBodyInfo> {
        let mut stack = vec![body];
        while let Some(node) = stack.pop() {
            if node.id() != body.id() && is_js_function(node.kind()) {
                continue;
            }
            if node.kind() == "call_expression"
                && let (Some(func_raw), Some(args)) = (
                    node.child_by_field_name("function"),
                    node.child_by_field_name("arguments"),
                )
            {
                let mut func = unwrap_expression(func_raw);
                if func.kind() == "await_expression"
                    && let Some(inner) = func.named_child(0)
                {
                    func = unwrap_expression(inner);
                }
                let mut inner_method: Option<String> = None;
                let mut inline_base: Option<(Option<String>, Option<String>)> = None;
                let mut target_url_arg_idx: usize = 0;
                let mut delegated_method_arg_idx: Option<usize> = None;
                let is_http_call = match func.kind() {
                    "identifier" => {
                        let fname = self.text(func).trim();
                        if matches!(
                            fname,
                            "fetch" | "$fetch" | "ofetch" | "useFetch" | "axios" | "ky" | "got"
                        ) {
                            true
                        } else if let Some((fp, ps, dm, u_idx, m_idx)) = known_wrappers.get(fname) {
                            if !fp.is_empty() || ps.is_some() {
                                inline_base = Some((
                                    (!fp.is_empty()).then(|| fp.clone()),
                                    ps.clone(),
                                ));
                            }
                            inner_method = Some(dm.clone());
                            target_url_arg_idx = *u_idx;
                            delegated_method_arg_idx = *m_idx;
                            true
                        } else {
                            false
                        }
                    }
                    "member_expression" => {
                        let obj = func.child_by_field_name("object");
                        let prop = func
                            .child_by_field_name("property")
                            .map(|p| self.text(p).trim());
                        match (obj, prop) {
                            (Some(o), Some("fetch"))
                                if matches!(
                                    self.text(o).trim(),
                                    "window" | "globalThis" | "self"
                                ) =>
                            {
                                true
                            }
                            (Some(o), Some(pname))
                                if matches!(self.text(unwrap_expression(o)).trim(), "this" | "super")
                                    && known_this.contains_key(pname) =>
                            {
                                let (fp, ps, dm, u_idx, m_idx) = &known_this[pname];
                                if !fp.is_empty() || ps.is_some() {
                                    inline_base = Some((
                                        (!fp.is_empty()).then(|| fp.clone()),
                                        ps.clone(),
                                    ));
                                }
                                inner_method = Some(dm.clone());
                                target_url_arg_idx = *u_idx;
                                delegated_method_arg_idx = *m_idx;
                                true
                            }
                            (Some(o), Some(verb)) if http_verb(verb).is_some() => {
                                let o_unwrapped = unwrap_expression(o);
                                if o_unwrapped.kind() == "call_expression" {
                                    if let Some(base) = self.inline_client_create_base(o_unwrapped)
                                    {
                                        inline_base = Some(base);
                                        inner_method = http_verb(verb);
                                        true
                                    } else {
                                        false
                                    }
                                } else {
                                    let oname = self.text(o_unwrapped).trim();
                                    if is_client_library(oname)
                                        || self.http_client_vars.contains(oname)
                                    {
                                        inner_method = http_verb(verb);
                                        true
                                    } else {
                                        false
                                    }
                                }
                            }
                            _ => false,
                        }
                    }
                    _ => false,
                };

                if is_http_call
                    && let Some(raw_url_arg) = args.named_child(target_url_arg_idx)
                {
                    let mut effective_url_arg = raw_url_arg;
                    let mut obj_method_node: Option<Node<'t>> = None;
                    let raw_u = unwrap_expression(raw_url_arg);
                    if raw_u.kind() == "object" {
                        let mut ow = raw_u.walk();
                        for ch in raw_u.named_children(&mut ow) {
                            if ch.kind() == "pair"
                                && let (Some(k), Some(v)) = (
                                    ch.child_by_field_name("key"),
                                    ch.child_by_field_name("value"),
                                )
                            {
                                let key = unquote(self.text(k).trim()).unwrap_or(self.text(k).trim());
                                if matches!(key, "url" | "path") {
                                    effective_url_arg = v;
                                } else if key == "method" {
                                    obj_method_node = Some(v);
                                }
                            } else if ch.kind() == "shorthand_property_identifier" {
                                let k = self.text(ch).trim();
                                if matches!(k, "url" | "path") {
                                    effective_url_arg = ch;
                                } else if k == "method" {
                                    obj_method_node = Some(ch);
                                }
                            }
                        }
                    }

                    let mut matched_url: Option<(usize, String, Option<String>)> = None;
                    'url_slots: for (pidx, slot_names) in params.iter().enumerate() {
                        for p in slot_names {
                            if let Some((pref, psym)) = self.wrapper_url_prefix(effective_url_arg, p)
                            {
                                matched_url = Some((pidx, pref, psym));
                                break 'url_slots;
                            }
                        }
                    }

                    let find_param_slot = |ident: &str| -> Option<usize> {
                        params
                            .iter()
                            .enumerate()
                            .find_map(|(i, slot)| slot.iter().any(|p| p == ident).then_some(i))
                    };
                    let method_ident_of = |n: Node<'t>| -> Option<String> {
                        let u = unwrap_expression(n);
                        if u.kind() == "identifier" {
                            Some(self.text(u).trim().to_owned())
                        } else if u.kind() == "member_expression"
                            && let (Some(mo), Some(mp)) = (
                                u.child_by_field_name("object"),
                                u.child_by_field_name("property"),
                            )
                            && self.text(mp).trim() == "method"
                        {
                            Some(self.text(unwrap_expression(mo)).trim().to_owned())
                        } else {
                            None
                        }
                    };

                    if let Some((url_param_idx, mut prefix, mut prefix_sym)) = matched_url {
                        if let Some((ibase, isym)) = inline_base {
                            if let Some(b) = ibase {
                                if !b.is_empty() && prefix_sym.is_none() {
                                    prefix = if prefix.is_empty() {
                                        b
                                    } else {
                                        join_route_path(&b, &prefix)
                                    };
                                }
                            } else if prefix_sym.is_none() {
                                prefix_sym = isym;
                            }
                        }
                        let opts_arg = if inner_method.is_none() {
                            args.named_child(target_url_arg_idx + 1)
                        } else {
                            None
                        };
                        let mut opts_param_idx = None;
                        let mut method_param_idx = None;
                        let mut default_method = inner_method.unwrap_or_else(|| "GET".to_owned());

                        if let Some(dm_idx) = delegated_method_arg_idx
                            && let Some(dm_arg) = args.named_child(dm_idx)
                        {
                            if let Some(ident) = method_ident_of(dm_arg)
                                && let Some(idx) = find_param_slot(&ident)
                            {
                                if idx != url_param_idx {
                                    method_param_idx = Some(idx);
                                }
                            } else if let Some(lit) = self.literal(unwrap_expression(dm_arg))
                                && let Some(v) = http_verb(&lit)
                            {
                                default_method = v;
                            }
                        }

                        if let Some(mn) = obj_method_node {
                            if let Some(ident) = method_ident_of(mn)
                                && let Some(idx) = find_param_slot(&ident)
                            {
                                if idx != url_param_idx {
                                    method_param_idx = Some(idx);
                                }
                            } else if let Some(lit) = self.literal(unwrap_expression(mn))
                                && let Some(v) = http_verb(&lit)
                            {
                                default_method = v;
                            }
                        }

                        if let Some(oa) = opts_arg {
                            let oa_u = unwrap_expression(oa);
                            if oa_u.kind() == "identifier"
                                && let Some(idx) = find_param_slot(self.text(oa_u).trim())
                                && idx != url_param_idx
                            {
                                opts_param_idx = Some(idx);
                            } else if oa_u.kind() == "object" {
                                let mut ow = oa_u.walk();
                                let mut bound_mparam = false;
                                for ch in oa_u.named_children(&mut ow) {
                                    let val_ident = if ch.kind() == "shorthand_property_identifier"
                                        && self.text(ch).trim() == "method"
                                    {
                                        Some("method".to_owned())
                                    } else if ch.kind() == "pair"
                                        && ch
                                            .child_by_field_name("key")
                                            .is_some_and(|k| self.text(k).trim() == "method")
                                    {
                                        ch.child_by_field_name("value").and_then(method_ident_of)
                                    } else {
                                        None
                                    };
                                    if let Some(vt) = val_ident
                                        && let Some(idx) = find_param_slot(&vt)
                                    {
                                        if idx != url_param_idx {
                                            method_param_idx = Some(idx);
                                        }
                                        bound_mparam = true;
                                        break;
                                    }
                                }
                                if !bound_mparam {
                                    default_method = self.options_method(oa);
                                }
                            } else {
                                default_method = self.options_method(oa);
                            }
                        }
                        return Some(WrapperBodyInfo {
                            fixed_prefix: prefix,
                            prefix_symbol: prefix_sym,
                            default_method,
                            url_param_idx,
                            method_param_idx,
                            opts_param_idx,
                            inner_lines: [self.line_of(node), self.call_line(effective_url_arg)],
                        });
                    }
                }
            }
            let mut walk = node.walk();
            for c in node.named_children(&mut walk) {
                stack.push(c);
            }
        }
        None
    }

    /// True when `node` directly names URL parameter `param` or its URL property
    /// (`param.url`, `param.path`, `param.endpoint`, `param.uri`).
    fn matches_url_param(&self, node: Node<'t>, param: &str) -> bool {
        let u = unwrap_expression(node);
        if u.kind() == "identifier" && self.text(u).trim() == param {
            return true;
        }
        u.kind() == "member_expression"
            && u.child_by_field_name("object")
                .is_some_and(|mo| self.text(unwrap_expression(mo)).trim() == param)
            && u.child_by_field_name("property")
                .is_some_and(|mp| matches!(self.text(mp).trim(), "url" | "path" | "endpoint" | "uri"))
    }

    /// Match a URL expression inside a wrapper function whose trailing suffix is `param`:
    /// `param`, `param.url`, `'/api' + param`, `API_BASE + param`, `` `/api${param}` ``,
    /// `` `${API_BASE}${param}` ``, or `new URL(<inner>, ...)`.
    fn wrapper_url_prefix(&self, expr: Node<'t>, param: &str) -> Option<(String, Option<String>)> {
        let expr = unwrap_expression(expr);
        if self.matches_url_param(expr, param) {
            return Some((String::new(), None));
        }
        if expr.kind() == "new_expression"
            && let Some(ctor) = expr
                .child_by_field_name("constructor")
                .or_else(|| expr.named_child(0))
            && matches!(
                self.text(ctor).trim(),
                "URL" | "Request" | "window.URL" | "globalThis.URL"
            )
            && let Some(arg0) = expr
                .child_by_field_name("arguments")
                .and_then(|a| a.named_child(0))
        {
            return self.wrapper_url_prefix(arg0, param);
        }
        if matches!(
            expr.kind(),
            "binary_expression" | "binary_operator" | "binary" | "additive_expression"
        ) {
            let op = expr
                .child_by_field_name("operator")
                .map(|o| self.text(o).trim())
                .unwrap_or("");
            if op == "+" || op.is_empty() {
                let left = expr
                    .child_by_field_name("left")
                    .or_else(|| expr.named_child(0))?;
                let right = unwrap_expression(
                    expr.child_by_field_name("right")
                        .or_else(|| expr.named_child(1))?,
                );
                if self.matches_url_param(right, param) {
                    if let Some(p) = self
                        .eval_url_expr(left, &self.url_defs)
                        .or_else(|| self.literal(left))
                    {
                        let p = if p == "/" { String::new() } else { p };
                        if !p.ends_with('/') {
                            return Some((p, None));
                        }
                        return None;
                    }
                    if let Some(sym) = self.constant_name(left) {
                        let resolved = self.resolve_symbol_alias(&sym);
                        if resolved.starts_with("process.env.")
                            || resolved.starts_with("import.meta.env.")
                            || resolved.starts_with("Deno.env.")
                        {
                            return Some((
                                pano_contracts::escape::UNRESOLVED_PREFIX.to_owned(),
                                None,
                            ));
                        }
                        let head = resolved.split('.').next().unwrap_or(&resolved);
                        if !self.is_locally_shadowed(left, head) {
                            return Some((String::new(), Some(resolved)));
                        }
                    }
                    return Some((
                        pano_contracts::escape::UNRESOLVED_PREFIX.to_owned(),
                        None,
                    ));
                }
            }
        }
        if matches!(expr.kind(), "template_string" | "string") {
            let mut walk = expr.walk();
            let children: Vec<Node<'t>> = expr
                .named_children(&mut walk)
                .filter(|c| !matches!(c.kind(), "string_start" | "string_end"))
                .collect();
            let last = *children.last()?;
            let interp_inner = |n: Node<'t>| -> Option<Node<'t>> {
                if n.kind() == "template_substitution" {
                    n.named_child(0).map(unwrap_expression)
                } else if n.kind() == "interpolation" {
                    n.child_by_field_name("expression")
                        .or_else(|| n.named_child(0))
                        .map(unwrap_expression)
                } else {
                    None
                }
            };
            if let Some(inner) = interp_inner(last)
                && self.matches_url_param(inner, param)
            {
                let mut prefix = String::new();
                let mut prefix_sym: Option<String> = None;
                let mut at_start = true;
                for &child in &children[..children.len() - 1] {
                    match child.kind() {
                        "string_fragment" | "string_content" => {
                            let frag = self.text(child);
                            if !frag.is_empty() {
                                prefix.push_str(frag);
                                at_start = false;
                            }
                        }
                        "template_substitution" | "interpolation" => {
                            let sub = interp_inner(child)?;
                            if let Some(val) = self
                                .eval_url_expr(sub, &self.url_defs)
                                .or_else(|| self.literal(sub))
                            {
                                if val != "/" {
                                    prefix.push_str(&val);
                                }
                                at_start = false;
                            } else if at_start && prefix_sym.is_none() {
                                if let Some(sym) = self.constant_name(sub) {
                                    let resolved = self.resolve_symbol_alias(&sym);
                                    if resolved.starts_with("process.env.")
                                        || resolved.starts_with("import.meta.env.")
                                        || resolved.starts_with("Deno.env.")
                                    {
                                        prefix.push_str(pano_contracts::escape::UNRESOLVED_PREFIX);
                                    } else if !self.is_locally_shadowed(
                                        sub,
                                        resolved.split('.').next().unwrap_or(&resolved),
                                    ) {
                                        prefix_sym = Some(resolved);
                                    } else {
                                        prefix.push_str(pano_contracts::escape::UNRESOLVED_PREFIX);
                                    }
                                } else {
                                    prefix.push_str(pano_contracts::escape::UNRESOLVED_PREFIX);
                                }
                                at_start = false;
                            } else {
                                return None;
                            }
                        }
                        _ => return None,
                    }
                }
                if prefix == "/" {
                    prefix.clear();
                }
                if !prefix.ends_with('/') {
                    return Some((prefix, prefix_sym));
                }
            }
        }
        None
    }

    /// True if `name` is bound by an enclosing function parameter, catch/for binding, or local
    /// variable inside an enclosing function scope (shadowing any top-level or imported constant).
    fn is_locally_shadowed(&self, node: Node<'t>, name: &str) -> bool {
        let mut cur = node.parent();
        let mut inside_fn = false;
        let mut blocks = Vec::new();
        while let Some(p) = cur {
            let k = p.kind();
            if matches!(
                k,
                "function_declaration"
                    | "function_expression"
                    | "function"
                    | "arrow_function"
                    | "generator_function"
                    | "generator_function_declaration"
                    | "method_definition"
            ) {
                inside_fn = true;
                if let Some(params) = p
                    .child_by_field_name("parameters")
                    .or_else(|| p.child_by_field_name("parameter"))
                    && self.pattern_binds_name(params, name)
                {
                    return true;
                }
            } else if k == "catch_clause" {
                if let Some(param) = p.child_by_field_name("parameter")
                    && self.pattern_binds_name(param, name)
                {
                    return true;
                }
            } else if k == "statement_block" {
                blocks.push(p);
            }
            cur = p.parent();
        }
        if !inside_fn {
            return false;
        }
        for block in blocks {
            let mut walk = block.walk();
            for stmt in block.named_children(&mut walk) {
                if matches!(stmt.kind(), "lexical_declaration" | "variable_declaration") {
                    let is_const = self.text(stmt).trim_start().starts_with("const");
                    let mut sw = stmt.walk();
                    for decl in stmt.named_children(&mut sw) {
                        if decl.kind() == "variable_declarator"
                            && let Some(lhs) = decl.child_by_field_name("name")
                            && self.pattern_binds_name(lhs, name)
                        {
                            // A local `const BASE = '/api/v1'` with a literal string is fine;
                            // any `let`/`var` or non-literal `const` shadows module constants.
                            let has_static_lit = is_const
                                && decl
                                    .child_by_field_name("value")
                                    .and_then(|v| self.plain_string(v))
                                    .is_some();
                            if !has_static_lit {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        false
    }

    fn pattern_binds_name(&self, node: Node<'t>, name: &str) -> bool {
        match node.kind() {
            "identifier" | "shorthand_property_identifier_pattern" => self.text(node) == name,
            "required_parameter" | "optional_parameter" | "rest_pattern" => node
                .child_by_field_name("pattern")
                .or_else(|| node.named_child(0))
                .is_some_and(|c| self.pattern_binds_name(c, name)),
            "assignment_pattern" => node
                .child_by_field_name("left")
                .is_some_and(|c| self.pattern_binds_name(c, name)),
            "pair_pattern" => node
                .child_by_field_name("value")
                .is_some_and(|c| self.pattern_binds_name(c, name)),
            "formal_parameters" | "object_pattern" | "array_pattern" => {
                let mut w = node.walk();
                node.named_children(&mut w)
                    .any(|c| self.pattern_binds_name(c, name))
            }
            _ => false,
        }
    }

    /// Collect Express router/app variable names and HTTP client instance variables in JS/TS.
    fn is_py_http_client_ctor(&self, call_node: Node<'t>) -> bool {
        let Some(fn_n) = call_node.child_by_field_name("function") else {
            return false;
        };
        let ftext = self.text(fn_n).trim();
        matches!(
            ftext,
            "requests.Session"
                | "Session"
                | "httpx.Client"
                | "httpx.AsyncClient"
                | "AsyncClient"
                | "aiohttp.ClientSession"
                | "ClientSession"
                | "TestClient"
                | "AsyncTestClient"
                | "fastapi.testclient.TestClient"
                | "starlette.testclient.TestClient"
        ) || (ftext == "Client"
            && (self.source.contains("httpx") || self.source.contains("testclient")))
    }

    fn py_named_arg(&self, args: Node<'t>, key: &str) -> Option<Node<'t>> {
        let mut aw = args.walk();
        for ch in args.named_children(&mut aw) {
            if ch.kind() == "keyword_argument"
                && ch
                    .child_by_field_name("name")
                    .is_some_and(|k| self.text(k).trim() == key)
            {
                return ch.child_by_field_name("value");
            }
        }
        None
    }

    fn extract_py_request_method_and_url(&self, args: Node<'t>) -> (String, Option<Node<'t>>) {
        let mut pos_args = Vec::new();
        let mut kw_method = None;
        let mut kw_url = None;
        let mut aw = args.walk();
        for ch in args.named_children(&mut aw) {
            if ch.kind() == "keyword_argument" {
                let k = ch
                    .child_by_field_name("name")
                    .map(|n| self.text(n).trim())
                    .unwrap_or("");
                if k == "method" {
                    kw_method = ch.child_by_field_name("value");
                } else if k == "url" {
                    kw_url = ch.child_by_field_name("value");
                }
            } else {
                pos_args.push(ch);
            }
        }
        let m_node = kw_method.or_else(|| pos_args.first().copied());
        let u_node = kw_url.or_else(|| {
            if kw_method.is_some() {
                pos_args.first().copied()
            } else {
                pos_args.get(1).copied()
            }
        });
        let method = m_node
            .and_then(|a| self.literal(a))
            .and_then(|l| http_verb(&l))
            .unwrap_or_else(|| "ANY".to_owned());
        (method, u_node)
    }

    fn extract_py_base_url(&self, call_node: Node<'t>) -> Option<(String, Option<String>)> {
        let args = call_node.child_by_field_name("arguments")?;
        let val = self.py_named_arg(args, "base_url").or_else(|| {
            let ftext = call_node
                .child_by_field_name("function")
                .map(|f| self.text(f).trim())
                .unwrap_or("");
            if ftext.ends_with("ClientSession") {
                args.named_child(0)
                    .filter(|n| n.kind() != "keyword_argument")
            } else {
                None
            }
        })?;
        let (u, s) = self.client_url(val);
        let u = u?;
        let norm = if u != "/" {
            u.trim_end_matches('/').to_owned()
        } else {
            u
        };
        Some((norm, s))
    }

    /// Pre-scan Python AST for HTTP client objects (`requests.Session()`, `httpx.Client()`,
    /// `httpx.AsyncClient()`, `aiohttp.ClientSession()`, `TestClient()`) in assignments and
    /// `with`/`async with ... as c:` blocks, recording their variable/attribute names and any
    /// `base_url=` keyword argument.
    fn collect_python_http_clients(&mut self, language: &str) {
        if language != "python" {
            return;
        }
        let mut found_vars: Vec<String> = Vec::new();
        let mut found_bases: Vec<(String, String, Option<String>, u32, bool)> = Vec::new();
        let mut stack = vec![(self.root, false)];
        while let Some((node, in_fn)) = stack.pop() {
            match node.kind() {
                "assignment" => {
                    if let (Some(left), Some(right_raw)) = (
                        node.child_by_field_name("left"),
                        node.child_by_field_name("right"),
                    ) {
                        let right = if right_raw.kind() == "await" {
                            right_raw.named_child(0).unwrap_or(right_raw)
                        } else {
                            right_raw
                        };
                        if right.kind() == "call" && self.is_py_http_client_ctor(right) {
                            let target = self.text(left).trim().to_owned();
                            if !target.is_empty() {
                                found_vars.push(target.clone());
                                if let Some((pref, sym)) = self.extract_py_base_url(right) {
                                    found_bases.push((
                                        target,
                                        pref,
                                        sym,
                                        self.line_of(node),
                                        !in_fn,
                                    ));
                                }
                            }
                        }
                    }
                }
                "as_pattern" => {
                    let mut expr_node = None;
                    let mut alias_node = None;
                    let mut aw = node.walk();
                    for ch in node.named_children(&mut aw) {
                        if ch.kind() == "as_pattern_target" {
                            alias_node = ch.named_child(0).or(Some(ch));
                        } else if expr_node.is_none() {
                            expr_node = Some(ch);
                        }
                    }
                    if let (Some(expr_raw), Some(alias)) = (expr_node, alias_node) {
                        let expr = if expr_raw.kind() == "await" {
                            expr_raw.named_child(0).unwrap_or(expr_raw)
                        } else {
                            expr_raw
                        };
                        if expr.kind() == "call" && self.is_py_http_client_ctor(expr) {
                            let target = self.text(alias).trim().to_owned();
                            if !target.is_empty() {
                                found_vars.push(target.clone());
                                if let Some((pref, sym)) = self.extract_py_base_url(expr) {
                                    found_bases.push((
                                        target,
                                        pref,
                                        sym,
                                        self.line_of(node),
                                        !in_fn,
                                    ));
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            let next_in_fn = in_fn || matches!(node.kind(), "function_definition" | "lambda");
            let mut walk = node.walk();
            for c in node.named_children(&mut walk) {
                stack.push((c, next_in_fn));
            }
        }
        self.http_client_vars.extend(found_vars);
        self.py_client_base_urls.extend(found_bases);
    }

    fn collect_express_routers(&mut self, language: &str) {
        if !matches!(language, "typescript" | "tsx" | "javascript" | "jsx") {
            return;
        }
        let has_express_hint =
            self.source.contains("express") || self.source.contains("Router");
        if !has_express_hint {
            return;
        }
        let mut stack = vec![self.root];
        while let Some(node) = stack.pop() {
            match node.kind() {
                "variable_declarator" => {
                    if let (Some(lhs), Some(val)) = (
                        node.child_by_field_name("name"),
                        node.child_by_field_name("value"),
                    ) && lhs.kind() == "identifier"
                    {
                        let var_name = self.text(lhs).trim();
                        let val = unwrap_expression(val);
                        if val.kind() == "call_expression"
                            && let Some(func) = val.child_by_field_name("function")
                        {
                            let ftext = self.text(func).trim();
                            if ftext == "express"
                                || ftext == "Router"
                                || ftext == "PromiseRouter"
                                || ftext.ends_with(".Router")
                            {
                                self.express_routers.insert(var_name.to_owned());
                            } else if let Some((obj, prop)) = ftext.rsplit_once('.')
                                && matches!(prop, "create" | "extend")
                                && is_client_library(obj.trim())
                            {
                                self.http_client_vars.insert(var_name.to_owned());
                            }
                        }
                    }
                    if let (Some(lhs), Some(ty)) = (
                        node.child_by_field_name("name"),
                        node.child_by_field_name("type"),
                    ) && lhs.kind() == "identifier"
                        && is_express_type_annotation(self.text(ty))
                    {
                        self.express_routers.insert(self.text(lhs).trim().to_owned());
                    }
                }
                "required_parameter" | "optional_parameter" => {
                    if let (Some(pat), Some(ty)) = (
                        node.child_by_field_name("pattern"),
                        node.child_by_field_name("type"),
                    ) && pat.kind() == "identifier"
                        && is_express_type_annotation(self.text(ty))
                    {
                        self.express_routers.insert(self.text(pat).trim().to_owned());
                    }
                }
                "call_expression" => {
                    if let Some(func) = node.child_by_field_name("function")
                        && func.kind() == "member_expression"
                        && func
                            .child_by_field_name("property")
                            .is_some_and(|p| self.text(p) == "use")
                    {
                        if let Some(obj) = func.child_by_field_name("object") {
                            let head = self.text(obj).trim().split('.').next().unwrap_or("");
                            if is_plain_name(head) && !is_client_library(head) {
                                self.express_routers.insert(head.to_owned());
                            }
                        }
                        if let Some(args) = node.child_by_field_name("arguments") {
                            let mut aw = args.walk();
                            for arg in args.named_children(&mut aw) {
                                if arg.kind() == "identifier" {
                                    let t = self.text(arg).trim();
                                    if is_plain_name(t) && !is_client_library(t) {
                                        self.express_routers.insert(t.to_owned());
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            let mut walk = node.walk();
            for c in node.named_children(&mut walk) {
                stack.push(c);
            }
        }
    }

    /// Evaluate a static URL expression against `known` top-level constants.
    ///
    /// Handles string literals, `http(s)://host/path` (without credentials), composed templates
    /// (`${ROOT}/v1`), `+` concatenation (`ROOT + '/v1'`), object members (`URLS.base`), and
    /// fallback defaults (`process.env.X || '/api/v1'`, `process.env.X ?? '/api/v1'`).
    fn eval_url_expr(&self, node: Node<'t>, known: &BTreeMap<String, String>) -> Option<String> {
        let node = unwrap_expression(node);
        if node.kind() == "expression_list" && node.named_child_count() == 1 {
            return self.eval_url_expr(node.named_child(0)?, known);
        }
        if let Some(s) = self.plain_string(node) {
            return normalize_static_url_value(&s);
        }
        if let Some(sym) = self.constant_name(node) {
            return known.get(&sym).cloned();
        }
        if node.kind() == "template_string" {
            let mut joined = String::new();
            let mut walk = node.walk();
            for child in node.named_children(&mut walk) {
                match child.kind() {
                    "string_fragment" => joined.push_str(self.text(child)),
                    "template_substitution" => {
                        let inner = child.named_child(0)?;
                        let resolved = self.eval_url_expr(inner, known)?;
                        joined.push_str(&resolved);
                    }
                    _ => return None,
                }
            }
            return normalize_static_url_value(&joined);
        }
        if matches!(
            node.kind(),
            "binary_expression" | "binary_operator" | "binary" | "additive_expression"
        ) {
            let left = node.child_by_field_name("left").or_else(|| node.named_child(0))?;
            let right = node.child_by_field_name("right").or_else(|| node.named_child(1))?;
            let op = node
                .child_by_field_name("operator")
                .map(|o| self.text(o).trim())
                .unwrap_or("");
            if matches!(op, "||" | "??" | "or") {
                return self
                    .eval_url_expr(left, known)
                    .or_else(|| self.eval_url_expr(right, known));
            }
            if op == "+" || op.is_empty() {
                let l = self.eval_url_expr(left, known)?;
                let r = self.eval_url_expr(right, known)?;
                let combined = format!("{}{}", l.trim_end_matches('/'), r);
                return normalize_static_url_value(&combined);
            }
        }
        None
    }

    /// Collect static URL base definitions (`url_defs`) from top-level immutable bindings.
    fn collect_url_defs(&mut self, language: &str) {
        if !matches!(
            language,
            "python" | "typescript" | "tsx" | "javascript" | "jsx" | "go" | "rust"
        ) {
            return;
        }
        let mut mutable: HashSet<String> = HashSet::new();
        let mut entries: Vec<(Option<String>, Node<'t>)> = Vec::new();
        let mut pending = vec![(self.root, true)];
        while let Some((parent, always)) = pending.pop() {
            let mut walk = parent.walk();
            for node in parent.named_children(&mut walk) {
                match node.kind() {
                    "export_statement" => {
                        if let Some(decl) = node.child_by_field_name("declaration") {
                            pending.push((decl, always));
                        } else if let Some(val) = node.child_by_field_name("value") {
                            if always {
                                entries.push((Some("default".to_owned()), val));
                            }
                        } else {
                            // `export default expr;` may carry the value as a named child.
                            let text = self.text(node).trim_start();
                            if always && text.starts_with("export default ") {
                                let mut ew = node.walk();
                                if let Some(val) = node
                                    .named_children(&mut ew)
                                    .find(|c| c.kind() != "decorator")
                                {
                                    entries.push((Some("default".to_owned()), val));
                                }
                            } else {
                                pending.push((node, always));
                            }
                        }
                    }
                    "expression_statement" | "lexical_declaration" | "variable_declaration"
                    | "const_declaration" => {
                        pending.push((node, always));
                    }
                    "if_statement" | "else_clause" | "elif_clause" | "try_statement"
                    | "except_clause" | "catch_clause" | "finally_clause" | "with_statement"
                    | "block" | "statement_block" => {
                        pending.push((node, false));
                    }
                    "variable_declarator" => {
                        let is_const = self.text(parent).trim_start().starts_with("const");
                        if let Some(lhs) = node.child_by_field_name("name") {
                            let name = self.text(lhs).trim();
                            if is_plain_name(name) && !name.contains('.') {
                                if !always || !is_const {
                                    mutable.insert(name.to_owned());
                                } else if let Some(val) = node.child_by_field_name("value") {
                                    entries.push((Some(name.to_owned()), val));
                                }
                            }
                        }
                    }
                    "assignment" | "const_spec" | "const_item" => {
                        let (lfield, rfield) = if node.kind() == "assignment" {
                            ("left", "right")
                        } else {
                            ("name", "value")
                        };
                        if let Some(lhs) = node.child_by_field_name(lfield) {
                            let name = self.text(lhs).trim();
                            if is_plain_name(name) && !name.contains('.') {
                                if !always {
                                    mutable.insert(name.to_owned());
                                } else if let Some(val) = node.child_by_field_name(rfield) {
                                    entries.push((Some(name.to_owned()), val));
                                }
                            }
                        }
                    }
                    "assignment_expression"
                    | "augmented_assignment"
                    | "augmented_assignment_expression" => {
                        if let Some(lhs) = node.child_by_field_name("left") {
                            let head = self.text(lhs).trim().split('.').next().unwrap_or("");
                            if is_plain_name(head) {
                                mutable.insert(head.to_owned());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        // Any top-level name assigned more than once is ambiguous.
        let mut counts: HashMap<String, usize> = HashMap::new();
        for (name, _) in &entries {
            if let Some(n) = name {
                *counts.entry(n.clone()).or_insert(0) += 1;
            }
        }
        for (n, c) in counts {
            if c > 1 {
                mutable.insert(n);
            }
        }
        let mut known: BTreeMap<String, String> = BTreeMap::new();
        for _ in 0..3 {
            let before = known.len();
            for (name_opt, val_node) in &entries {
                let Some(name) = name_opt.as_deref() else {
                    continue;
                };
                if mutable.contains(name) {
                    continue;
                }
                let unwrapped = unwrap_expression(*val_node);
                if unwrapped.kind() == "object" {
                    let mut ow = unwrapped.walk();
                    for pair in unwrapped.named_children(&mut ow) {
                        if pair.kind() == "pair"
                            && let (Some(k), Some(v)) = (
                                pair.child_by_field_name("key"),
                                pair.child_by_field_name("value"),
                            )
                        {
                            let key = unquote(self.text(k).trim()).unwrap_or(self.text(k).trim());
                            if is_plain_name(key)
                                && !key.contains('.')
                                && let Some(resolved) = self.eval_url_expr(v, &known)
                                && resolved.starts_with('/')
                            {
                                known.insert(format!("{name}.{key}"), resolved);
                            }
                        }
                    }
                } else if let Some(resolved) = self.eval_url_expr(unwrapped, &known)
                    && resolved.starts_with('/')
                {
                    known.insert(name.to_owned(), resolved);
                }
            }
            if known.len() == before {
                break;
            }
        }
        for m in &mutable {
            known.remove(m);
            let prefix = format!("{m}.");
            known.retain(|k, _| !k.starts_with(&prefix));
        }
        let mut aliases: BTreeMap<String, String> = BTreeMap::new();
        for (name_opt, val_node) in &entries {
            let Some(name) = name_opt.as_deref() else {
                continue;
            };
            if mutable.contains(name) || known.contains_key(name) {
                continue;
            }
            let unwrapped = unwrap_expression(*val_node);
            if unwrapped.kind() == "object" {
                let mut ow = unwrapped.walk();
                for pair in unwrapped.named_children(&mut ow) {
                    if pair.kind() == "pair"
                        && let (Some(k), Some(v)) = (
                            pair.child_by_field_name("key"),
                            pair.child_by_field_name("value"),
                        )
                    {
                        let key = unquote(self.text(k).trim()).unwrap_or(self.text(k).trim());
                        let full = format!("{name}.{key}");
                        if is_plain_name(key)
                            && !key.contains('.')
                            && !known.contains_key(&full)
                            && let Some(rhs_sym) = self.constant_name(unwrap_expression(v))
                            && rhs_sym != full
                        {
                            aliases.insert(full, rhs_sym);
                        }
                    }
                }
            } else if let Some(rhs_sym) = self.constant_name(unwrapped)
                && rhs_sym != name
            {
                aliases.insert(name.to_owned(), rhs_sym);
            }
        }
        self.url_defs = known;
        self.url_symbol_aliases = aliases;
    }

    /// A scope whose prefix is not a constant is dropped: its routes keep the path they state.
    fn scope<'r>(
        &self,
        pack_id: &'r str,
        key_prefix: &str,
        m: &Bound<'t>,
    ) -> Option<ScopeRange<'r>> {
        let body = m.first("scope.body")?;
        let prefix = match m.first("scope.resource") {
            Some(r) => format!("{}/:id", self.literal(r)?),
            None => m
                .first("scope.prefix")
                .map_or_else(|| Some(key_prefix.to_owned()), |p| self.literal(p))?,
        };
        Some(ScopeRange {
            pack_id,
            body: body.byte_range(),
            prefix,
            name: m.first("scope.name").and_then(|n| self.name(n)),
            collection: m.first("scope.collection").is_some(),
        })
    }

    /// `path` under every scope of the pack that encloses `at`.
    fn scoped_path(
        &self,
        pack_id: &str,
        at: Node<'t>,
        path: &str,
        scopes: &[ScopeRange<'_>],
    ) -> String {
        // `~/x` is an ASP.NET template that ignores the controller route.
        if let Some(absolute) = path.strip_prefix("~/") {
            return format!("/{absolute}");
        }
        let mut full = String::new();
        let mut controller = None;
        if ABSOLUTE_CHILD_PATHS.contains(&pack_id) && path.starts_with('/') {
            return path.to_owned();
        }
        let position = at.start_byte();
        for scope in scopes {
            if scope.pack_id != pack_id || !scope.body.contains(&position) {
                continue;
            }
            if scope.collection {
                full = full.strip_suffix("/:id").unwrap_or(&full).to_owned();
            }
            if !scope.prefix.is_empty() {
                full = join_route_path(&full, &scope.prefix);
            }
            controller = scope.name.as_deref().or(controller);
        }
        let joined = if full.is_empty() {
            path.to_owned()
        } else {
            join_route_path(&full, path)
        };
        match controller {
            Some(name) => {
                let short = name
                    .strip_suffix("Controller")
                    .unwrap_or(name)
                    .to_ascii_lowercase();
                joined.replace("[controller]", &short)
            }
            None => joined,
        }
    }

    /// The router a registration is made on: a variable, or `None` plus the enclosing function when
    /// the receiver is a fresh builder chain that is not bound to a variable.
    fn owner(&self, receiver: Node<'t>) -> (Option<String>, Option<String>) {
        let scope = self.enclosing_function(receiver);
        let mut cur = receiver;
        loop {
            let next = [
                "function",
                "receiver",
                "object",
                "value",
                "operand",
                "expression",
                "target",
            ]
            .iter()
            .find_map(|f| cur.child_by_field_name(f));
            // Swift navigation and call expressions carry no field on the callee.
            let next = next.or_else(|| {
                (cur.kind().contains("call") && !cur.kind().contains("suffix"))
                    .then(|| cur.named_child(0))
                    .flatten()
            });
            let Some(next) = next else { break };
            cur = next;
        }
        let chained = cur.id() != receiver.id() && self.passes_call(receiver);
        let root = self.text(cur).trim();
        let is_variable = is_plain_name(root)
            && !(chained
                && (root.starts_with(|c: char| c.is_ascii_uppercase()) || self.is_callee(cur)));
        if is_variable {
            let name = if chained {
                root
            } else {
                self.text(receiver).trim()
            };
            return (Some(name.to_owned()), scope);
        }
        (self.bound_variable(receiver), scope)
    }

    fn passes_call(&self, node: Node<'t>) -> bool {
        self.text(node).contains('(')
    }

    /// True when `node` is what a call expression calls (`express` in `express()`).
    fn is_callee(&self, node: Node<'t>) -> bool {
        node.parent().is_some_and(|p| {
            p.kind().contains("call")
                && p.child_by_field_name("function")
                    .or_else(|| p.named_child(0))
                    .is_some_and(|f| f.id() == node.id())
        })
    }

    /// Variable that the expression around `node` initializes.
    fn bound_variable(&self, node: Node<'t>) -> Option<String> {
        let mut cur = node;
        while let Some(parent) = cur.parent() {
            let kind = parent.kind();
            let field = match kind {
                "variable_declarator" | "property_declaration" | "var_spec" => "name",
                "let_declaration" => "pattern",
                "assignment"
                | "assignment_expression"
                | "short_var_declaration"
                | "assignment_statement" => "left",
                _ if kind.contains("function")
                    || kind.contains("method")
                    || kind.contains("block")
                    || kind == "program" =>
                {
                    return None;
                }
                _ => {
                    cur = parent;
                    continue;
                }
            };
            let target = parent
                .child_by_field_name(field)
                .or_else(|| parent.named_child(0))?;
            let name = self.text(target).trim().trim_start_matches("mut ").trim();
            return is_plain_name(name).then(|| name.to_owned());
        }
        None
    }

    fn enclosing_function(&self, node: Node<'t>) -> Option<String> {
        let mut cur = node;
        while let Some(parent) = cur.parent() {
            let kind = parent.kind();
            if kind.contains("function")
                || kind.contains("method")
                || kind == "constructor_declaration"
            {
                if let Some(name) = parent.child_by_field_name("name") {
                    return self.name(name);
                }
                if let Some(name) = self.bound_variable(parent) {
                    return Some(name);
                }
            }
            cur = parent;
        }
        None
    }

    fn emit(
        &self,
        rule: &QueryRule,
        m: &Bound<'t>,
        scopes: &[ScopeRange<'_>],
        rel_path: &str,
        out: &mut Collected,
        pending_injections: &mut Vec<crate::injection::InjectionJob>,
    ) {
        if !self.match_is_valid(m) {
            out.warn_malformed_once(
                rel_path,
                &rule.pack_id,
                &rule.rule_id,
                "skipped match with error/missing/out-of-bounds capture during emit",
            );
            return;
        }
        let ids = || (rule.pack_id.clone(), rule.rule_id.clone());
        let spec = &rule.spec;
        match spec.emit {
            TsQueryEmitKind::Scope => {}
            TsQueryEmitKind::Route => self.emit_route(rule, m, scopes, out),
            TsQueryEmitKind::Client => {
                let Some(at) = m.first("client.url") else {
                    return;
                };
                let mut receiver = m.first("client.receiver").and_then(|n| self.name(n));
                let raw_receiver = m
                    .first("client.receiver")
                    .map(|n| self.text(n).trim().to_owned());
                let mut confirmed = receiver
                    .as_deref()
                    .is_none_or(|r| is_client_library(r) || self.http_client_vars.contains(r))
                    || raw_receiver
                        .as_deref()
                        .is_some_and(|r| self.http_client_vars.contains(r));
                let mut inline_override: Option<(Option<String>, Option<String>)> = None;
                if let Some(recv_node) = m.first("client.receiver")
                    && unwrap_expression(recv_node).kind() == "call_expression"
                {
                    let Some((inline_base, inline_sym)) = self.inline_client_create_base(recv_node)
                    else {
                        return;
                    };
                    inline_override = Some((inline_base, inline_sym));
                    receiver = None;
                    confirmed = true;
                }
                let bound = m.first("client.method").and_then(|n| {
                    http_verb(&self.literal(n).unwrap_or_else(|| self.text(n).to_owned()))
                });
                let from_options = || {
                    m.first("client.options")
                        .map(|o| self.options_method(o))
                        .or_else(|| {
                            let u = unwrap_expression(at);
                            if u.kind() == "new_expression"
                                && u.child_by_field_name("constructor")
                                    .or_else(|| u.named_child(0))
                                    .is_some_and(|c| self.text(c).trim().ends_with("Request"))
                                && let Some(req_opts) = u
                                    .child_by_field_name("arguments")
                                    .and_then(|a| a.named_child(1))
                            {
                                Some(self.options_method(req_opts))
                            } else {
                                None
                            }
                        })
                };
                let default = || {
                    spec.default_method
                        .clone()
                        .unwrap_or_else(|| "GET".to_owned())
                };
                let method = bound.or_else(from_options).unwrap_or_else(default);
                let enclosing_symbol = self.enclosing_function(at);
                let line = self.call_line(at);
                let mut emitted: HashSet<(String, Option<String>)> = HashSet::new();
                for (mut raw_url, mut prefix_symbol) in self.client_urls(at) {
                    if let Some((ref inline_base, ref inline_sym)) = inline_override {
                        if let Some(base) = inline_base {
                            if !base.is_empty() && prefix_symbol.is_none() {
                                raw_url = raw_url.map(|u| join_route_path(base, &u));
                            }
                        } else if prefix_symbol.is_none() {
                            prefix_symbol = inline_sym.clone();
                        }
                    }
                    let Some(url) = raw_url
                        .map(|u| {
                            if rule.pack_id == "expo" {
                                clean_route_path("expo", &u)
                            } else {
                                u
                            }
                        })
                        .filter(|u| {
                            if prefix_symbol.is_some() {
                                u.is_empty() || u.starts_with('/') || is_http_target(u)
                            } else {
                                is_http_target(u)
                            }
                        })
                    else {
                        continue;
                    };
                    if !emitted.insert((url.clone(), prefix_symbol.clone())) {
                        continue;
                    }
                    let (pack_id, rule_id) = ids();
                    out.client_calls.push(HttpClientCall {
                        pack_id,
                        rule_id,
                        method: method.clone(),
                        url,
                        prefix_symbol,
                        receiver: receiver.clone(),
                        confirmed,
                        enclosing_symbol: enclosing_symbol.clone(),
                        line,
                    });
                }
            }
            TsQueryEmitKind::Mount => self.emit_mount(rule, m, scopes, out),
            TsQueryEmitKind::Topic | TsQueryEmitKind::Di | TsQueryEmitKind::Table => {
                let (capture, kind) = match spec.emit {
                    TsQueryEmitKind::Topic => ("topic.name", ContractKind::Topic),
                    TsQueryEmitKind::Table => ("table.name", ContractKind::Table),
                    _ => ("di.target", ContractKind::Topic),
                };
                for at in m.all(capture) {
                    let value = match spec.emit {
                        // A type or function name is a valid key for DI and RPC; topics and tables
                        // are strings.
                        TsQueryEmitKind::Di => self.literal(at).or_else(|| self.name(at)),
                        TsQueryEmitKind::Topic
                            if spec.contract_kind == Some(ContractKind::Grpc) =>
                        {
                            self.literal(at).or_else(|| self.name(at))
                        }
                        _ => self.literal(at),
                    };
                    let Some(value) = value.filter(|v| !v.trim().is_empty()) else {
                        continue;
                    };
                    let contract_kind = spec.contract_kind.unwrap_or(kind);
                    let named = format!("{}{value}", spec.key_prefix);
                    let key = match (spec.emit, contract_kind) {
                        (TsQueryEmitKind::Di, _) => di_contract_key(&named),
                        (TsQueryEmitKind::Table, _) => table_contract_key(&named),
                        (_, ContractKind::Topic) => topic_contract_key(&named),
                        _ => named,
                    };
                    let (pack_id, rule_id) = ids();
                    out.topic_events.push(TopicEvent {
                        pack_id,
                        rule_id,
                        contract_kind,
                        key,
                        role: spec.role.unwrap_or(ContractRole::Consumer),
                        symbol: m
                            .first("route.handler")
                            .and_then(|n| self.name(n))
                            .or_else(|| self.enclosing_function(at)),
                        line: self.call_line(at),
                    });
                }
            }
            TsQueryEmitKind::Edge => {
                for to in m.all("edge.to") {
                    // A JSX tag names a component, never a string constant.
                    let name = if is_jsx_tag_name(to) {
                        self.name(to)
                    } else {
                        self.literal(to).or_else(|| self.name(to))
                    };
                    let Some(name) = name else { continue };
                    let (pack_id, rule_id) = ids();
                    out.call_hints.push(SynthesizedCallHint {
                        pack_id,
                        rule_id,
                        from: m
                            .first("edge.from")
                            .and_then(|n| self.name(n))
                            .or_else(|| self.enclosing_function(to)),
                        to: name,
                        label: m
                            .first("edge.label")
                            .and_then(|n| self.name(n))
                            .or_else(|| spec.label.clone())
                            .unwrap_or_else(|| "reference".to_owned()),
                        line: self.line_of(to),
                    });
                }
            }
            TsQueryEmitKind::Flow => {
                let anchor = m
                    .first("flow.to")
                    .or_else(|| m.first("flow.sink"))
                    .or_else(|| m.first("flow.prefix"))
                    .or_else(|| m.first("flow.method"));
                let Some(at) = anchor else { return };
                let from_sym = m
                    .first("flow.from")
                    .and_then(|n| self.literal(n).or_else(|| self.name(n)))
                    .or_else(|| self.enclosing_function(at));
                let flow_method = m
                    .first("flow.method")
                    .and_then(|n| {
                        http_verb(&self.literal(n).unwrap_or_else(|| self.text(n).to_owned()))
                    })
                    .or_else(|| spec.default_method.clone());

                // 1. Wrapper/helper flow definition (`@flow.prefix` / `@flow.method` / `@flow.sink`)
                if (m.first("flow.prefix").is_some()
                    || m.first("flow.sink").is_some()
                    || (m.first("flow.method").is_some() && m.first("flow.to").is_none()))
                    && let Some(target_wrapper) = from_sym.clone()
                {
                    let (prefix, prefix_symbol) = match m.first("flow.prefix") {
                        Some(pnode) => match self.literal(pnode) {
                            Some(lit) => (clean_route_path(&rule.pack_id, &lit), None),
                            None => (String::new(), self.constant_name(pnode)),
                        },
                        None => (String::new(), None),
                    };
                    let (pack_id, rule_id) = ids();
                    out.mounts.push(RouterMount {
                        pack_id,
                        rule_id,
                        owner: None,
                        owner_scope: None,
                        target: target_wrapper,
                        target_is_module: false,
                        prefix,
                        prefix_symbol,
                        default_method: flow_method.clone(),
                        line: self.call_line(at),
                    });
                }

                // 2. Direct call/RPC flow (`@flow.to`)
                for to_node in m.all("flow.to") {
                    let Some(to_name) = self.literal(to_node).or_else(|| self.name(to_node)) else {
                        continue;
                    };
                    let to_trimmed = to_name.trim();
                    if to_trimmed.is_empty() {
                        continue;
                    }
                    let line = self.call_line(to_node);
                    let (pack_id, rule_id) = ids();
                    out.call_hints.push(SynthesizedCallHint {
                        pack_id: pack_id.clone(),
                        rule_id: rule_id.clone(),
                        from: from_sym.clone(),
                        to: to_trimmed.to_owned(),
                        label: spec.label.clone().unwrap_or_else(|| "flow".to_owned()),
                        line,
                    });
                    if let Some(ckind) = spec.contract_kind {
                        let named = format!("{}{to_trimmed}", spec.key_prefix);
                        let key = match ckind {
                            ContractKind::Http => pano_contracts::http_contract_key(
                                flow_method.as_deref().unwrap_or("ANY"),
                                &named,
                            ),
                            ContractKind::Topic => topic_contract_key(&named),
                            ContractKind::Table => table_contract_key(&named),
                            _ => named,
                        };
                        out.topic_events.push(TopicEvent {
                            pack_id,
                            rule_id,
                            contract_kind: ckind,
                            key,
                            role: spec.role.unwrap_or(ContractRole::Consumer),
                            symbol: from_sym.clone(),
                            line,
                        });
                    }
                }
            }
            TsQueryEmitKind::Guard => {
                for mw_node in m.all("guard.middleware") {
                    let Some(mw) = self.literal(mw_node).or_else(|| self.name(mw_node)) else {
                        continue;
                    };
                    let mw = mw.trim().to_owned();
                    if mw.is_empty() {
                        continue;
                    }
                    let target = m
                        .first("guard.target")
                        .and_then(|n| self.literal(n).or_else(|| self.name(n)))
                        .or_else(|| self.enclosing_function(mw_node));
                    let line = self.call_line(mw_node);
                    let (pack_id, rule_id) = ids();
                    out.call_hints.push(SynthesizedCallHint {
                        pack_id: pack_id.clone(),
                        rule_id: rule_id.clone(),
                        from: target.clone(),
                        to: mw.clone(),
                        label: spec.label.clone().unwrap_or_else(|| "guard".to_owned()),
                        line,
                    });
                    if let Some(ckind) = spec.contract_kind {
                        let key = di_contract_key(&format!("{}guard:{mw}", spec.key_prefix));
                        out.topic_events.push(TopicEvent {
                            pack_id,
                            rule_id,
                            contract_kind: ckind,
                            key,
                            role: spec.role.unwrap_or(ContractRole::Consumer),
                            symbol: target,
                            line,
                        });
                    }
                }
            }
            TsQueryEmitKind::Orm => {
                let anchor = m
                    .first("schema.table")
                    .or_else(|| m.first("schema.model"));
                let Some(at) = anchor else { return };
                let model_name = m
                    .first("schema.model")
                    .and_then(|n| self.literal(n).or_else(|| self.name(n)));
                let raw_table = m
                    .first("schema.table")
                    .and_then(|n| self.literal(n).or_else(|| self.name(n)))
                    .or_else(|| model_name.as_deref().map(camel_to_snake));
                let Some(table) = raw_table
                    .map(|t| t.trim().trim_matches(['"', '\'', '`']).to_owned())
                    .filter(|t| !t.is_empty() && t.len() <= MAX_NAME_LEN)
                else {
                    return;
                };
                let cols: Vec<String> = m
                    .all("schema.column")
                    .filter_map(|n| self.literal(n).or_else(|| self.name(n)))
                    .collect();
                let rels: Vec<String> = m
                    .all("schema.relation")
                    .filter_map(|n| self.literal(n).or_else(|| self.name(n)))
                    .collect();
                let detail = match (cols.is_empty(), rels.is_empty()) {
                    (true, true) => None,
                    (false, true) => Some(format!("columns={}", cols.join(","))),
                    (true, false) => Some(format!("relations={}", rels.join(","))),
                    (false, false) => Some(format!(
                        "columns={};relations={}",
                        cols.join(","),
                        rels.join(",")
                    )),
                };
                let op_raw = m
                    .first("schema.op")
                    .and_then(|n| self.literal(n).or_else(|| self.name(n)))
                    .unwrap_or_default();
                let op_low = op_raw.to_ascii_lowercase();
                let line = self.call_line(at);
                let seq_order = crate::facts_extract::migration_seq_from_path(rel_path);

                let (schema_kind, inferred_role) = if op_low.contains("droptable")
                    || op_low.contains("drop_table")
                {
                    (Some(SchemaFactKind::SqlDropTable), ContractRole::Migration)
                } else if op_low.contains("altertable")
                    || op_low.contains("alter_table")
                    || op_low.contains("addcolumn")
                    || op_low.contains("dropcolumn")
                {
                    (Some(SchemaFactKind::SqlAlterTable), ContractRole::Migration)
                } else if op_low.contains("createtable") || op_low.contains("create_table") {
                    (
                        Some(SchemaFactKind::SqlCreateTable),
                        if seq_order.is_some() {
                            ContractRole::Migration
                        } else {
                            ContractRole::Schema
                        },
                    )
                } else if matches!(
                    op_low.as_str(),
                    "pgtable"
                        | "mysqltable"
                        | "sqlitetable"
                        | "entity"
                        | "table"
                        | "model"
                        | "define"
                ) || spec.role == Some(ContractRole::Schema)
                {
                    (Some(SchemaFactKind::OrmModel), ContractRole::Schema)
                } else if matches!(
                    op_low.as_str(),
                    "insert" | "create" | "save" | "upsert" | "bulkcreate"
                ) {
                    (None, ContractRole::Producer)
                } else {
                    (None, ContractRole::Consumer)
                };

                let role = spec.role.unwrap_or(inferred_role);
                if let Some(sk) = schema_kind {
                    out.cst.schemas.push(SchemaFact {
                        kind: sk,
                        name: table.clone(),
                        parent: model_name.clone(),
                        detail,
                        seq_order: (role == ContractRole::Migration).then_some(seq_order).flatten(),
                        line,
                    });
                }
                let (pack_id, rule_id) = ids();
                let named = format!("{}{table}", spec.key_prefix);
                out.topic_events.push(TopicEvent {
                    pack_id,
                    rule_id,
                    contract_kind: spec.contract_kind.unwrap_or(if role == ContractRole::Migration {
                        ContractKind::Migration
                    } else {
                        ContractKind::Table
                    }),
                    key: table_contract_key(&named),
                    role,
                    symbol: model_name.or_else(|| self.enclosing_function(at)),
                    line,
                });
            }
            TsQueryEmitKind::Env => {
                let role = spec.role.unwrap_or(ContractRole::Consumer);
                let access_role = if role == ContractRole::Producer {
                    EnvAccessRole::Define
                } else {
                    EnvAccessRole::Read
                };
                for at in m.all("env.key") {
                    let Some(raw_key) = self.literal(at).or_else(|| self.name(at)) else {
                        continue;
                    };
                    let line = self.call_line(at);
                    // SECURITY INVARIANT: strictly validate key-only via `EnvKeyOnly::strict_key`
                    // (any `=value` is structurally rejected; secret values never enter IR).
                    let Ok(sanitized) =
                        EnvKeyOnly::strict_key(raw_key.trim(), access_role, FileId::INVALID, line)
                    else {
                        continue;
                    };
                    let enc = self.enclosing_function(at);
                    out.cst
                        .literals
                        .push(LiteralFact::from_env_key(&sanitized, enc.clone()));
                    if rule.pack_id != "env-overlays" {
                        let (pack_id, rule_id) = ids();
                        out.topic_events.push(TopicEvent {
                            pack_id,
                            rule_id,
                            contract_kind: ContractKind::Env,
                            key: env_contract_key(&sanitized),
                            role,
                            symbol: enc,
                            line,
                        });
                    }
                }
            }
            TsQueryEmitKind::Inject => {
                let guest_lang = m
                    .first("inject.language")
                    .and_then(|n| self.literal(n).or_else(|| self.name(n)))
                    .or_else(|| spec.inject_language.clone());
                let Some(guest_lang) = guest_lang.filter(|g| !g.trim().is_empty()) else {
                    return;
                };
                for content_node in m.all("inject.content") {
                    if !self.capture_is_valid(Some("inject.content"), content_node) {
                        out.warn_malformed_once(
                            rel_path,
                            &rule.pack_id,
                            &rule.rule_id,
                            "skipped malformed inject.content capture",
                        );
                        continue;
                    }
                    let ranges = crate::injection::extract_content_ranges(
                        content_node,
                        self.source,
                        self.map,
                    );
                    if ranges.is_empty() {
                        continue;
                    }
                    let (pack_id, rule_id) = ids();
                    pending_injections.push(crate::injection::InjectionJob {
                        pack_id,
                        rule_id,
                        guest_lang: guest_lang.clone(),
                        ranges,
                        enclosing_symbol: self.enclosing_function(content_node),
                    });
                }
            }
        }
    }

    fn emit_route(
        &self,
        rule: &QueryRule,
        m: &Bound<'t>,
        scopes: &[ScopeRange<'_>],
        out: &mut Collected,
    ) {
        let spec = &rule.spec;
        let default = spec.default_method.as_deref().unwrap_or("ANY");
        let Some(at) = [
            "route.resource",
            "route.path",
            "route.method",
            "route.owner",
        ]
        .iter()
        .find_map(|name| m.first(name)) else {
            return;
        };
        let mut handler = m.first("route.handler").and_then(|n| self.handler_name(n));
        if rule.pack_id == "rails"
            && m.first("route.handler").is_none()
            && at.kind() == "simple_symbol"
        {
            // `post :cancel` inside a resource runs the action of the same name.
            handler = m.first("route.path").and_then(|n| self.literal(n));
        }
        let (owner, owner_scope) = match m.first("route.owner") {
            Some(node) => {
                if rule.pack_id == "express" {
                    let raw = self.text(node).trim();
                    let head = raw.split(['.', '(']).next().unwrap_or(raw).trim();
                    if is_client_library(head) || self.http_client_vars.contains(head) {
                        return;
                    }
                    let known_router = raw.starts_with("express(")
                        || raw.starts_with("Router(")
                        || self.express_routers.contains(head)
                        || is_express_router_name(raw);
                    if !known_router {
                        return;
                    }
                }
                self.owner(node)
            }
            None => (None, None),
        };
        // (verb, path, handler) of every route this match declares.
        let mut routes: Vec<(String, String, Option<String>)> = Vec::new();

        if m.first("route.resource").is_some() {
            let Some(base) = self.literal(at) else { return };
            let actions = |capture: &str| -> Vec<String> {
                m.all(capture)
                    .flat_map(|n| {
                        self.text(n)
                            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    })
                    .filter(|word| !word.is_empty())
                    .map(str::to_owned)
                    .collect()
            };
            let (only, except) = (actions("route.only"), actions("route.except"));
            // Rails `resource :profile` has one item: no index and no `:id`.
            let singular = m
                .first("route.method")
                .is_some_and(|n| self.text(n) == "resource");
            for (names, verb, suffix) in RESOURCE_ACTIONS {
                if singular && names.contains(&"index") {
                    continue;
                }
                let suffix = if singular { "" } else { suffix };
                let listed = |list: &[String]| names.iter().any(|n| list.iter().any(|a| a == n));
                if (only.is_empty() || listed(&only)) && !listed(&except) {
                    let handler = match (rule.pack_id.as_str(), &handler) {
                        ("laravel", Some(class)) => Some(format!(
                            "{class}::{}",
                            if names[0] == "create" {
                                "store"
                            } else {
                                names[0]
                            }
                        )),
                        ("rails", None) => {
                            Some(format!("{}::{}", base.trim_matches('/'), names[0]))
                        }
                        _ => handler.clone(),
                    };
                    routes.push(((*verb).to_owned(), format!("{base}{suffix}"), handler));
                }
            }
        } else {
            let mut segments = Vec::new();
            let mut parts: Vec<Node<'t>> = m.all("route.path").collect();
            if let [list] = parts[..]
                && list.kind() == "value_arguments"
            {
                // Vapor states each path segment as one unlabelled argument.
                let mut walk = list.walk();
                parts = list
                    .named_children(&mut walk)
                    .filter(|a| a.child_by_field_name("name").is_none())
                    .filter_map(|a| a.child_by_field_name("value"))
                    .collect();
            }
            for node in parts {
                match self.literal(node) {
                    Some(s) => segments.push(s),
                    None => return,
                }
            }
            let mut path = segments.join("/");
            if rule.pack_id == "goframe"
                && let Some(tagged) = struct_tag(&path, "path")
            {
                let methods = struct_tag(&path, "method").unwrap_or_default();
                let handler = handler
                    .as_deref()
                    .map(|h| h.trim_end_matches("Req").to_owned());
                let verbs: Vec<String> = methods.split(',').filter_map(http_verb).collect();
                let line = self.call_line(at);
                for method in if verbs.is_empty() {
                    vec![default.to_owned()]
                } else {
                    verbs
                } {
                    out.routes.push(ExtractedRoute {
                        pack_id: rule.pack_id.clone(),
                        rule_id: rule.rule_id.clone(),
                        method,
                        path: tagged.clone(),
                        handler: handler.clone(),
                        owner: None,
                        owner_scope: None,
                        role: ContractRole::Producer,
                        line,
                    });
                }
                return;
            }
            let mut verbs: Vec<String> = m
                .all("route.method")
                .filter_map(|n| {
                    http_verb(&self.literal(n).unwrap_or_else(|| self.text(n).to_owned()))
                })
                .collect();
            if verbs.is_empty() && matches!(rule.pack_id.as_str(), "fastapi" | "flask") {
                verbs.extend(self.python_call_methods_kwarg(at));
            }
            // Go 1.22 and GoFrame patterns state the verb in the path: `"GET /users/{id}"`,
            // `"POST:/users"`.
            if let Some((verb, rest)) = path.split_once([' ', ':'])
                && let Some(verb) = http_verb(verb)
            {
                verbs = vec![verb];
                path = rest.trim().to_owned();
            }
            if path.contains([' ', '\n']) || path.contains("://") {
                return;
            }
            path = clean_route_path(&rule.pack_id, &path);
            if let Some(prefix) = m.first("route.prefix").and_then(|n| self.literal(n)) {
                path = join_route_path(&prefix, &path);
            }
            if let Some(chain) = m.first("route.chain") {
                for (verb, handler) in self.method_chain(chain) {
                    routes.push((verb, path.clone(), handler));
                }
            }
            if routes.is_empty() {
                if verbs.is_empty() {
                    verbs.push(default.to_owned());
                }
                for verb in verbs {
                    routes.push((verb, path.clone(), handler.clone()));
                }
            }
        }

        let line = self.call_line(at);
        for (method, mut path, handler) in routes {
            if let Some(action) = &handler {
                path = path.replace("[action]", &action.to_ascii_lowercase());
            }
            out.routes.push(ExtractedRoute {
                pack_id: rule.pack_id.clone(),
                rule_id: rule.rule_id.clone(),
                method,
                path: self.scoped_path(&rule.pack_id, at, &path, scopes),
                handler,
                owner: owner.clone(),
                owner_scope: owner_scope.clone(),
                role: spec.role.unwrap_or(ContractRole::Producer),
                line,
            });
        }
    }

    fn emit_mount(
        &self,
        rule: &QueryRule,
        m: &Bound<'t>,
        scopes: &[ScopeRange<'_>],
        out: &mut Collected,
    ) {
        let Some(at) = m
            .first("mount.target")
            .or_else(|| m.first("mount.module"))
            .or_else(|| m.first("mount.prefix"))
        else {
            return;
        };
        let (prefix, prefix_symbol) = match m.first("mount.prefix") {
            // A prefix that is not a constant is unknown, not empty: mounting without it would
            // state a wrong path. A client base URL may be a static expression or an imported
            // constant (`API_BASE`); an unresolvable explicit `baseURL` keeps `UNRESOLVED_PREFIX`.
            Some(node) => match self
                .eval_url_expr(node, &self.url_defs)
                .or_else(|| self.literal(node))
            {
                Some(p) => (p, None),
                // Another file may define the constant; `RouterMountPack` sees all files.
                None => match self.constant_name(node) {
                    Some(name)
                        if !self
                            .is_locally_shadowed(node, name.split('.').next().unwrap_or(&name)) =>
                    {
                        (String::new(), Some(self.resolve_symbol_alias(&name)))
                    }
                    _ if rule.spec.emit == TsQueryEmitKind::Mount
                        && rule.pack_id == "http-clients" =>
                    {
                        (pano_contracts::escape::UNRESOLVED_PREFIX.to_owned(), None)
                    }
                    None if self.text(node).trim() == "None" => (String::new(), None),
                    None if pano_contracts::escape::keeps_unresolved_prefix(&rule.pack_id) => {
                        (pano_contracts::escape::UNRESOLVED_PREFIX.to_owned(), None)
                    }
                    _ => return,
                },
            },
            None => (String::new(), None),
        };
        let prefix = clean_route_path(&rule.pack_id, &prefix);
        let prefix = self.scoped_path(&rule.pack_id, at, &prefix, scopes);
        let (mut owner, mut owner_scope) = match m.first("mount.owner") {
            Some(node) => self.owner(node),
            None => (None, None),
        };
        let mut targets: Vec<(String, bool)> = Vec::new();
        for node in m.all("mount.target") {
            let text = self.text(node).trim();
            // `users::router()` mounts what the function returns.
            let name = text.split_once('(').map_or(text, |(head, _)| head).trim();
            // Django REST Framework: `include(router.urls)` mounts `router`.
            let name = name.strip_suffix(".urls").unwrap_or(name);
            if name.len() <= MAX_NAME_LEN
                && name
                    .split(['.', ':'])
                    .all(|s| s.is_empty() || is_plain_name(s))
            {
                targets.push((name.to_owned(), false));
            }
        }
        for node in m.all("mount.module") {
            targets.extend(self.literal(node).map(|module| (module, true)));
        }
        if m.first("mount.target").is_none() && m.first("mount.module").is_none() {
            // `new Elysia({ prefix })` states the prefix of the router it creates, and
            // `setGlobalPrefix` that of every router.
            let target = if m.first("mount.owner").is_some() {
                owner.take().or(owner_scope.take()).unwrap_or_default()
            } else {
                pano_contracts::escape::GLOBAL_MOUNT_TARGET.to_owned()
            };
            targets.push((target, false));
        }
        for (target, target_is_module) in targets {
            out.mounts.push(RouterMount {
                pack_id: rule.pack_id.clone(),
                rule_id: rule.rule_id.clone(),
                owner: owner.clone(),
                owner_scope: owner_scope.clone(),
                target,
                target_is_module,
                prefix: prefix.clone(),
                prefix_symbol: prefix_symbol.clone(),
                default_method: None,
                line: self.call_line(at),
            });
        }
    }

    /// `API_PREFIX` or `config.API_PREFIX`: a name that may refer to a constant.
    fn constant_name(&self, node: Node<'t>) -> Option<String> {
        matches!(
            node.kind(),
            "identifier" | "attribute" | "member_expression" | "selector_expression"
        )
        .then(|| self.name(node))
        .flatten()
        .filter(|name| is_plain_name(name))
    }

    /// Record the top-level names of the file that hold one URL path (`API_PREFIX = "/api"`).
    ///
    /// Only paths are kept: they are what another file needs to compose a route, and a secret in
    /// a constant must not reach the facts.
    fn path_constants(&self, language: &str, out: &mut BTreeMap<String, Option<String>>) {
        if !matches!(
            language,
            "python" | "typescript" | "tsx" | "javascript" | "jsx" | "go" | "rust"
        ) {
            return;
        }
        // A value set under a condition is not the only one, so the name counts as unknown.
        let mut pending = vec![(self.root, true)];
        while let Some((parent, always)) = pending.pop() {
            let mut walk = parent.walk();
            for node in parent.named_children(&mut walk) {
                let (name, value, constant) = match node.kind() {
                    "export_statement" | "expression_statement" | "lexical_declaration"
                    | "const_declaration" => {
                        pending.push((node, always));
                        continue;
                    }
                    "if_statement" | "else_clause" | "elif_clause" | "try_statement"
                    | "except_clause" | "catch_clause" | "finally_clause" | "with_statement"
                    | "block" | "statement_block" => {
                        pending.push((node, false));
                        continue;
                    }
                    "assignment" => ("left", "right", true),
                    "assignment_expression"
                    | "augmented_assignment"
                    | "augmented_assignment_expression" => ("left", "right", false),
                    "variable_declarator" => (
                        "name",
                        "value",
                        self.text(parent).starts_with("const"),
                    ),
                    "const_spec" | "const_item" => ("name", "value", true),
                    _ => continue,
                };
                let Some(name) = node
                    .child_by_field_name(name)
                    .map(|n| self.text(n))
                    .filter(|n| is_plain_name(n) && !n.contains('.'))
                else {
                    continue;
                };
                let value = node
                    .child_by_field_name(value)
                    .filter(|_| always && constant)
                    .and_then(|v| self.plain_string(v))
                    .filter(|v| {
                        (v.starts_with('/')
                            || ((v.starts_with("http://") || v.starts_with("https://"))
                                && !v.contains('@')))
                            && v.len() <= MAX_NAME_LEN
                    });
                match out.get(name) {
                    Some(known) if *known == value => {}
                    Some(_) => {
                        out.insert(name.to_owned(), None);
                    }
                    None => {
                        out.insert(name.to_owned(), value);
                    }
                }
            }
        }
    }

    /// Value of a string literal without holes or escapes.
    fn plain_string(&self, node: Node<'t>) -> Option<String> {
        let node = unwrap_expression(node);
        if node.kind() == "expression_list" && node.named_child_count() == 1 {
            return self.plain_string(node.named_child(0)?);
        }
        if !matches!(
            node.kind(),
            "string"
                | "template_string"
                | "string_literal"
                | "interpreted_string_literal"
                | "raw_string_literal"
        ) {
            return None;
        }
        let mut walk = node.walk();
        let has_hole = node
            .named_children(&mut walk)
            .any(|c| matches!(c.kind(), "interpolation" | "template_substitution"));
        let text = unquote(self.text(node).trim())?;
        (!has_hole && !text.contains('\\')).then(|| text.to_owned())
    }

    /// Name of a route handler. `'users#show'`, `'UserController@show'` and
    /// `[UserController::class, 'show']` name the method; an inline function has no name.
    fn handler_name(&self, node: Node<'t>) -> Option<String> {
        let kind = node.kind();
        if let Some(name) = lazy_import_name(self.text(node)) {
            return Some(name);
        }
        if kind.contains("function")
            || kind.contains("lambda")
            || kind.contains("closure")
            || kind == "func_literal"
        {
            return None;
        }
        let raw = self.literal(node).or_else(|| self.name(node))?;
        let raw = raw.trim().trim_end_matches("::class");
        if let Some(pair) = raw.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            let (class, method) = pair.split_once(',')?;
            let class = class.trim().trim_end_matches("::class");
            let method = method.trim().trim_matches(['\'', '"']);
            return Some(format!(
                "{}::{method}",
                class.rsplit('\\').next().unwrap_or(class)
            ));
        }
        // Rails `admin/users#show`, CodeIgniter `catalog/lookup/$1`.
        let segments: Vec<&str> = raw
            .split('/')
            .filter(|s| !s.is_empty() && !s.starts_with('$'))
            .collect();
        let slashed = segments.join("::");
        let raw = if raw.contains('/') && !raw.starts_with('<') {
            slashed.as_str()
        } else {
            raw
        };
        let jsx = raw
            .trim_start_matches('<')
            .trim_end_matches('>')
            .trim_end_matches('/');
        let name = jsx.split_whitespace().next().unwrap_or(jsx);
        let name = name.replace(['#', '@'], "::");
        // `views.UserView.as_view()` is served by the class.
        let name = name
            .split_once(".as_view")
            .map_or(name.as_str(), |(class, _)| class)
            .to_owned();
        let name = name
            .split_once('(')
            .map_or(name.as_str(), |(head, _)| head)
            .to_owned();
        (!name.is_empty()).then_some(name)
    }

    /// `get(list).post(create)` (axum) and `web::get().to(list)` (actix) as (verb, handler) pairs.
    fn method_chain(&self, node: Node<'t>) -> Vec<(String, Option<String>)> {
        let Some(callee) = node.child_by_field_name("function") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let name_node = match callee.child_by_field_name("value") {
            Some(inner) => {
                out = self.method_chain(inner);
                callee.child_by_field_name("field").unwrap_or(callee)
            }
            None => callee,
        };
        let name = self
            .text(name_node)
            .rsplit("::")
            .next()
            .unwrap_or("")
            .trim();
        let argument = node
            .child_by_field_name("arguments")
            .and_then(|a| a.named_child(0))
            .and_then(|a| self.handler_name(a));
        if name == "to" {
            if let Some(last) = out.last_mut() {
                last.1 = argument;
            }
        } else if let Some(verb) = http_verb(name) {
            out.push((verb, argument));
        }
        out
    }

    /// Verb of a `fetch` options argument, by the same rule as the text-based matcher. A variable
    /// stands for the object literal that it is initialized with.
    /// Extract HTTP verbs from a Python `methods=['POST', ...]` / `methods=('PUT',)` /
    /// `methods={'DELETE'}` keyword argument on the enclosing `call` of `node`.
    fn python_call_methods_kwarg(&self, node: Node<'t>) -> Vec<String> {
        let mut cur = Some(node);
        let mut arg_list = None;
        while let Some(n) = cur {
            if n.kind() == "argument_list" {
                arg_list = Some(n);
                break;
            }
            if n.kind() == "call" {
                arg_list = n.child_by_field_name("arguments");
                break;
            }
            cur = n.parent();
        }
        let Some(args) = arg_list else {
            return Vec::new();
        };
        let Some(val) = self.py_named_arg(args, "methods") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let u = unwrap_expression(val);
        if matches!(u.kind(), "list" | "tuple" | "set") {
            let mut w = u.walk();
            for ch in u.named_children(&mut w) {
                if let Some(lit) = self.literal(ch)
                    && let Some(v) = http_verb(&lit)
                    && !out.contains(&v)
                {
                    out.push(v);
                }
            }
        } else if let Some(lit) = self.literal(u)
            && let Some(v) = http_verb(&lit)
        {
            out.push(v);
        }
        out
    }

    /// Extract an explicitly-stated HTTP method from a JS/TS options object (`{ method: 'POST' }`
    /// -> `Some("POST")`, `{ method: m }` -> `Some("ANY")`), returning `None` when the argument is
    /// not an options object or omits `method` (so cross-file wrapper calls inherit the wrapper's
    /// own fixed verb instead of overwriting it with `"ANY"` or `"GET"`).
    fn explicit_options_method(&self, node: Node<'t>) -> Option<String> {
        const DYNAMIC: &str = "ANY";
        let mut node = unwrap_expression(node);
        for _ in 0..MAX_VARIABLE_HOPS {
            if node.kind() != "identifier" {
                break;
            }
            match self.sole_initializer(node) {
                Some(value) => node = unwrap_expression(value),
                None => break,
            }
        }
        if node.kind() != "object" {
            return None;
        }
        let mut found: Option<String> = None;
        let mut walk = node.walk();
        for field in node.named_children(&mut walk) {
            match field.kind() {
                "pair" => {
                    let key = field.child_by_field_name("key").map(|k| self.text(k));
                    if key.map(|k| unquote(k).unwrap_or(k)) == Some("method") {
                        found = Some(
                            field
                                .child_by_field_name("value")
                                .and_then(|v| self.literal(v))
                                .and_then(|v| http_verb(&v))
                                .unwrap_or_else(|| DYNAMIC.to_owned()),
                        );
                    }
                }
                "shorthand_property_identifier" if self.text(field) == "method" => {
                    found = Some(DYNAMIC.to_owned());
                }
                _ => {}
            }
        }
        found
    }

    fn options_method(&self, node: Node<'t>) -> String {
        const DYNAMIC: &str = "ANY";
        let mut node = unwrap_expression(node);
        for _ in 0..MAX_VARIABLE_HOPS {
            if node.kind() != "identifier" {
                break;
            }
            match self.sole_initializer(node) {
                Some(value) => node = unwrap_expression(value),
                None => break,
            }
        }
        if node.kind() != "object" {
            return DYNAMIC.to_owned();
        }
        let mut method = "GET".to_owned();
        let mut walk = node.walk();
        for field in node.named_children(&mut walk) {
            match field.kind() {
                "pair" => {
                    let key = field.child_by_field_name("key").map(|k| self.text(k));
                    if key.map(|k| unquote(k).unwrap_or(k)) == Some("method") {
                        method = field
                            .child_by_field_name("value")
                            .and_then(|v| self.literal(v))
                            .and_then(|v| http_verb(&v))
                            .unwrap_or_else(|| DYNAMIC.to_owned());
                    }
                }
                "spread_element" => method = DYNAMIC.to_owned(),
                "shorthand_property_identifier" if self.text(field) == "method" => {
                    method = DYNAMIC.to_owned();
                }
                _ => {}
            }
        }
        method
    }

    /// Initial value of the JS/TS variable that `usage` reads, when the scope that declares it
    /// gives it one value and does not change its `method` later.
    fn sole_initializer(&self, usage: Node<'t>) -> Option<Node<'t>> {
        let name = self.text(usage);
        let mut cur = usage;
        while let Some(scope) = cur.parent() {
            let kind = scope.kind();
            // A parameter, a caught error or a loop variable: its value comes from elsewhere.
            let bound = [
                scope.child_by_field_name("parameters"),
                scope.child_by_field_name("parameter"),
                scope
                    .child_by_field_name("left")
                    .filter(|_| kind == "for_in_statement"),
            ];
            if bound.into_iter().flatten().any(|b| self.mentions(b, name)) {
                return None;
            }
            if kind == "program" || is_js_block(kind) {
                match self.declarations(scope, name)[..] {
                    [] => {}
                    [Some(value)] if !self.is_changed(scope, name) => return Some(value),
                    _ => return None,
                }
            }
            cur = scope;
        }
        None
    }

    /// Every declaration of `name` that belongs to `scope`: its initial value, or `None` for one
    /// that has no plain value (a destructured name, a function). Nested functions have their own
    /// scope, and so have nested blocks unless the declaration is a `var`.
    fn declarations(&self, scope: Node<'t>, name: &str) -> Vec<Option<Node<'t>>> {
        let mut found = Vec::new();
        let mut pending = vec![(scope, true)];
        while let Some((parent, direct)) = pending.pop() {
            let mut walk = parent.walk();
            for node in parent.named_children(&mut walk) {
                let kind = node.kind();
                if kind == "variable_declarator" && (direct || parent.kind() == "variable_declaration")
                    && let Some(target) = node.child_by_field_name("name")
                    && self.mentions(target, name)
                {
                    found.push(
                        node.child_by_field_name("value")
                            .filter(|_| target.kind() == "identifier"),
                    );
                }
                if is_js_function(kind) {
                    if direct
                        && node
                            .child_by_field_name("name")
                            .is_some_and(|n| self.text(n) == name)
                    {
                        found.push(None);
                    }
                    continue;
                }
                pending.push((node, direct && !is_js_block(kind)));
            }
        }
        found
    }

    /// True when code in `scope` assigns `name`, its `method`, or a computed field of it.
    fn is_changed(&self, scope: Node<'t>, name: &str) -> bool {
        let mut pending = vec![scope];
        while let Some(node) = pending.pop() {
            let is_name = |n: Option<Node<'t>>| n.is_some_and(|n| self.text(n) == name);
            let changed = match node.kind() {
                "assignment_expression" | "augmented_assignment_expression" => {
                    node.child_by_field_name("left").is_some_and(|left| {
                        let object = left.child_by_field_name("object");
                        match left.kind() {
                            "member_expression" => {
                                is_name(object)
                                    && left
                                        .child_by_field_name("property")
                                        .is_some_and(|p| self.text(p) == "method")
                            }
                            "subscript_expression" => is_name(object),
                            _ => self.mentions(left, name),
                        }
                    })
                }
                "call_expression" => {
                    node.child_by_field_name("function")
                        .is_some_and(|f| self.text(f) == "Object.assign")
                        && is_name(
                            node.child_by_field_name("arguments")
                                .and_then(|a| a.named_child(0)),
                        )
                }
                _ => false,
            };
            if changed {
                return true;
            }
            let mut walk = node.walk();
            pending.extend(node.named_children(&mut walk));
        }
        false
    }

    /// True when a leaf under `node` is the identifier `name`.
    fn mentions(&self, node: Node<'t>, name: &str) -> bool {
        let mut pending = vec![node];
        while let Some(node) = pending.pop() {
            if node.named_child_count() == 0 && self.text(node) == name {
                return true;
            }
            let mut walk = node.walk();
            pending.extend(node.named_children(&mut walk));
        }
        false
    }
}

/// Longest chain of variables that is followed to an object literal (`const b = a`).
const MAX_VARIABLE_HOPS: usize = 3;

fn is_js_function(kind: &str) -> bool {
    kind.contains("function") || kind == "method_definition"
}

/// Nodes that open a block scope for `let` and `const`.
fn is_js_block(kind: &str) -> bool {
    matches!(
        kind,
        "statement_block" | "switch_body" | "for_statement" | "for_in_statement" | "class_body"
    )
}

/// Strip `http(s)://host[:port]` from a full URL while preserving `${...}` template holes.
fn strip_url_origin(raw: &str) -> String {
    let rest = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"));
    let Some(rest) = rest else {
        return raw.to_owned();
    };
    let Some(slash) = rest.find('/') else {
        return "/".to_owned();
    };
    if rest[..slash].contains('@') {
        return raw.to_owned();
    }
    rest[slash..].to_owned()
}

/// The expression inside parentheses, `as const`, `satisfies T` and `!`.
fn unwrap_expression(mut node: Node<'_>) -> Node<'_> {
    while matches!(
        node.kind(),
        "parenthesized_expression"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
    ) && let Some(inner) = node.named_child(0)
    {
        node = inner;
    }
    node
}

/// True for the `Header` of `<Header title="x" />` and for the `Menu.Item` of `<Menu.Item>`.
fn is_jsx_tag_name(node: Node<'_>) -> bool {
    let mut tag = node;
    while let Some(parent) = tag.parent() {
        if !matches!(parent.kind(), "member_expression" | "nested_identifier") {
            return matches!(
                parent.kind(),
                "jsx_opening_element" | "jsx_self_closing_element"
            ) && parent
                .child_by_field_name("name")
                .is_some_and(|n| n.id() == tag.id());
        }
        tag = parent;
    }
    false
}

/// Packs where a nested path that starts with `/` is the full path, not a child segment.
const ABSOLUTE_CHILD_PATHS: &[&str] = &["aspnet", "react-router", "vue-router"];

/// Router path in the form that `normalize_http_path` reads: no regular-expression anchors or
/// groups (Django `re_path`), no CodeIgniter wildcards, no optional marks inside braces.
fn clean_route_path(pack_id: &str, raw: &str) -> String {
    let mut path = raw.replace("?}", "}");
    if path.starts_with('^') || path.ends_with('$') || path.contains("(?P<") {
        let body = path.trim_start_matches('^').trim_end_matches('$');
        let mut out = String::new();
        let mut rest = body;
        while let Some(open) = rest.find('(') {
            out.push_str(&rest[..open]);
            let mut depth = 0usize;
            let end = rest[open..]
                .char_indices()
                .find(|(_, c)| {
                    match c {
                        '(' => depth += 1,
                        ')' => depth -= 1,
                        _ => {}
                    }
                    depth == 0
                })
                .map_or(rest.len(), |(i, _)| open + i + 1);
            let group = &rest[open..end];
            let name = group
                .strip_prefix("(?P<")
                .and_then(|g| g.split_once('>'))
                .map_or("arg", |(name, _)| name);
            out.push_str(&format!("{{{name}}}"));
            rest = &rest[end..];
        }
        out.push_str(rest);
        path = out.replace('\\', "").replace("/?", "/");
    }
    for wildcard in [
        "(:num)",
        "(:any)",
        "(:segment)",
        "(:alphanum)",
        "(:alpha)",
        "(:hash)",
    ] {
        path = path.replace(wildcard, "{arg}");
    }
    if matches!(pack_id, "tanstack-router" | "expo") {
        // `_auth` and `(tabs)` group routes without a URL segment.
        let hidden = |s: &&str| s.starts_with('_') || (s.starts_with('(') && s.ends_with(')'));
        let kept: Vec<&str> = path.split('/').filter(|s| !hidden(s)).collect();
        let joined = kept.join("/");
        path = if joined.is_empty() {
            "/".to_owned()
        } else {
            joined
        };
    }
    path
}

/// Value of `key:"..."` in a Go struct tag.
fn struct_tag(tag: &str, key: &str) -> Option<String> {
    let at = tag
        .match_indices(key)
        .find(|(i, _)| *i == 0 || tag[..*i].ends_with([' ', '`']))?
        .0;
    let value = tag[at + key.len()..].strip_prefix(":\"")?;
    value.split('"').next().map(str::to_owned)
}

/// Component named by a lazy import: `() => import('./views/User.vue')`,
/// `() => import('./user').then(m => m.UserPage)`.
fn lazy_import_name(text: &str) -> Option<String> {
    let (_, after) = text.split_once("import(")?;
    if let Some((_, then)) = after.split_once(".then(")
        && let Some((_, name)) = then.rsplit_once('.')
    {
        let name = name.trim_end_matches(|c: char| !c.is_alphanumeric() && c != '_');
        return is_plain_name(name).then(|| name.to_owned());
    }
    let path = after
        .trim_start()
        .get(1..)?
        .split(['"', '\'', '`'])
        .next()?;
    let file = path.rsplit('/').next()?;
    let stem = file.split('.').next()?;
    is_plain_name(stem).then(|| stem.to_owned())
}

/// REST actions of a resource route: names (Rails and Laravel), verb, path suffix.
const RESOURCE_ACTIONS: &[(&[&str], &str, &str)] = &[
    (&["index", "list"], "GET", ""),
    (&["create", "store"], "POST", ""),
    (&["show", "retrieve"], "GET", "/:id"),
    (&["update"], "PUT", "/:id"),
    (&["update", "partial_update"], "PATCH", "/:id"),
    (&["destroy"], "DELETE", "/:id"),
];

/// HTTP verb in a method name of any framework: `get`, `MapGet`, `HttpGet`, `GetMapping`,
/// `HandleFunc`, `http.MethodGet`, `.GET`, `all`.
fn http_verb(raw: &str) -> Option<String> {
    let last = raw.trim().rsplit(['.', ':']).next()?.trim();
    let lower = last.to_ascii_lowercase();
    let core = lower
        .strip_prefix("map")
        .or_else(|| lower.strip_prefix("http"))
        .or_else(|| lower.strip_prefix("method"))
        .or_else(|| lower.strip_suffix("mapping"))
        .or_else(|| lower.strip_suffix("json"))
        .unwrap_or(&lower);
    let verb = match core {
        "get" | "post" | "put" | "patch" | "delete" | "head" | "options" => {
            core.to_ascii_uppercase()
        }
        "del" | "destroy" => "DELETE".to_owned(),
        "all" | "any" | "handle" | "handlefunc" | "request" => "ANY".to_owned(),
        _ => return None,
    };
    Some(verb)
}

/// Client names that need no declaration in the file.
fn is_client_library(name: &str) -> bool {
    matches!(
        name,
        "axios"
            | "ky"
            | "got"
            | "superagent"
            | "needle"
            | "$http"
            | "$axios"
            | "this.http"
            | "this.$http"
            | "this.$axios"
            | "this.httpClient"
            | "requests"
            | "httpx"
            | "http"
    )
}

/// A path, an absolute URL, or a template that starts with a base URL variable.
fn is_http_target(url: &str) -> bool {
    pano_contracts::is_plausible_http_route_path(url)
}

fn normalize_static_url_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_NAME_LEN
        || trimmed.contains(['\n', '\r', ' ', '\t'])
    {
        return None;
    }
    if let Some(scheme_idx) = trimmed.find("://") {
        let scheme = &trimmed[..scheme_idx];
        if !matches!(scheme, "http" | "https") || trimmed.contains('@') {
            return None;
        }
        let after = &trimmed[scheme_idx + 3..];
        let path = after.find('/').map_or("/", |i| &after[i..]);
        return Some(path.to_owned());
    }
    trimmed.starts_with('/').then(|| trimmed.to_owned())
}

fn is_express_type_annotation(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| matches!(tok, "Router" | "Express" | "Application" | "IRouter"))
}

fn is_express_router_name(raw: &str) -> bool {
    let tail = raw.rsplit('.').next().unwrap_or(raw).trim();
    matches!(tail, "app" | "router" | "routes" | "server" | "api")
        || tail.ends_with("App")
        || tail.ends_with("Router")
        || tail.ends_with("Routes")
        || tail.ends_with("Route")
}

fn is_plain_name(s: &str) -> bool {
    s.starts_with(|c: char| c.is_alphabetic() || c == '_' || c == '$')
        && s.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '$' | '.'))
}

fn is_member_name(s: &str) -> bool {
    is_plain_name(s) || s.strip_prefix('#').is_some_and(is_plain_name)
}

fn extract_simple_ts_type(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches(':').trim();
    let head = trimmed
        .split(['<', '|', '&', '[', '=', ',', ')', ';', ' ', '\t', '\n'])
        .next()?
        .trim();
    let leaf = head.rsplit('.').next().unwrap_or(head).trim();
    (!leaf.is_empty()
        && leaf.starts_with(|c: char| c.is_ascii_uppercase())
        && leaf.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$'))
        .then(|| leaf.to_owned())
}

/// Content of a quoted string in any supported language, or `None` when `text` is not one.
fn unquote(text: &str) -> Option<&str> {
    let body = text.trim_start_matches(['r', 'R', 'b', 'B', 'f', 'F', 'u', 'U', '@', '$']);
    let hashes = body.len() - body.trim_start_matches('#').len();
    let body = body.get(hashes..body.len().checked_sub(hashes)?)?;
    for quote in ["\"\"\"", "'''", "\"", "'", "`"] {
        if body.len() >= 2 * quote.len()
            && let Some(inner) = body.strip_prefix(quote).and_then(|b| b.strip_suffix(quote))
        {
            return Some(inner);
        }
    }
    None
}

/// Value of `name = "..."` (or `:=`, with or without a type) in `source`, when every such
/// assignment gives the same string. A use of the name that does not assign it says nothing: a JSX
/// tag (`<Name title="x">`), or an argument that passes it on (`prefix=prefix`, `title={title}`).
pub(crate) fn string_constant(source: &str, name: &str) -> Option<String> {
    if !is_plain_name(name) || name.contains('.') {
        return None;
    }
    let mut value: Option<&str> = None;
    for (at, _) in source.match_indices(name) {
        let before = source[..at].chars().next_back();
        if before.is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '$' | '.' | '<')) {
            continue;
        }
        let rest = source[at + name.len()..].lines().next().unwrap_or("");
        if rest.starts_with(|c: char| c.is_alphanumeric() || c == '_' || c == '(' || c == '.') {
            continue;
        }
        let Some((ty, rhs)) = rest.split_once('=') else {
            continue;
        };
        // Only a type annotation (or the `:` of `:=`) may stand between the name and `=`.
        let ty = ty.trim();
        let is_type = |t: &str| {
            t.chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '&' | '\'' | ' ' | '.'))
        };
        let declares = ty.is_empty()
            || ty.strip_prefix(':').is_some_and(is_type)
            || (is_type(ty) && is_go_declaration(&source[..at]));
        if rhs.starts_with(['=', '>', '~']) || !declares {
            continue;
        }
        let rhs = rhs.trim();
        let passed_on = rhs.trim_start_matches(['{', ' ']).strip_prefix(name);
        if passed_on.is_some_and(|after| {
            let after = after.trim_start();
            after.is_empty() || after.starts_with([',', ')', '}'])
        }) {
            continue;
        }
        let quote = rhs
            .chars()
            .next()
            .filter(|c| matches!(c, '"' | '\'' | '`'))?;
        let literal = rhs[1..].split(quote).next()?;
        if value.is_some_and(|v| v != literal) {
            return None;
        }
        value = Some(literal);
    }
    value.filter(|v| !v.is_empty()).map(str::to_owned)
}

/// True when a name that follows `before` is declared by Go's `const` or `var`, on the same line or
/// in a `const (` block. Only there does a type follow the name without a colon.
fn is_go_declaration(before: &str) -> bool {
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let (above, line) = before.split_at(line_start);
    match line.trim() {
        "const" | "var" => true,
        "" => above
            .lines()
            .rev()
            .find(|l| l.starts_with([')', '}']) || l.ends_with('('))
            .is_some_and(|l| matches!(l.trim_end_matches('(').trim(), "const" | "var")),
        _ => false,
    }
}

fn camel_to_snake(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for (idx, ch) in name.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verbs_of_every_framework_style() {
        for (raw, want) in [
            ("get", "GET"),
            ("MapPost", "POST"),
            ("HttpPut", "PUT"),
            ("GetMapping", "GET"),
            ("http.MethodPatch", "PATCH"),
            (".DELETE", "DELETE"),
            ("HandleFunc", "ANY"),
            ("del", "DELETE"),
        ] {
            assert_eq!(http_verb(raw).as_deref(), Some(want), "{raw}");
        }
        assert_eq!(http_verb("use"), None);
        assert_eq!(http_verb("getUser"), None);
    }

    #[test]
    fn quoted_strings_of_every_language() {
        for (raw, want) in [
            ("\"a\"", "a"),
            ("'a'", "a"),
            ("`a`", "a"),
            ("r'^x$'", "^x$"),
            ("r#\"a\"#", "a"),
            ("\"\"\"a\"\"\"", "a"),
            ("@\"a\"", "a"),
        ] {
            assert_eq!(unquote(raw), Some(want), "{raw}");
        }
        assert_eq!(unquote("name"), None);
        assert_eq!(unquote("\""), None);
    }

    #[test]
    fn string_constants_need_one_value() {
        let src = "const TOPIC: &str = \"a\";\nlet other = 1;\nif TOPIC == \"b\" {}\n";
        assert_eq!(string_constant(src, "TOPIC").as_deref(), Some("a"));
        assert_eq!(string_constant("x = 'a'\nx = 'b'\n", "x"), None);
        assert_eq!(
            string_constant("t := \"orders\"", "t").as_deref(),
            Some("orders")
        );
        assert_eq!(string_constant("topic = make()", "topic"), None);
    }

    #[test]
    fn a_name_followed_by_an_attribute_is_not_a_string_constant() {
        for src in [
            "<Header title=\"Orders\" />",
            "<Header title=\"Orders\" subtitle=\"Today\" />",
            "return Header title=\"Orders\"",
            "if (Header) x = \"a\"",
        ] {
            assert_eq!(string_constant(src, "Header"), None, "{src}");
        }
        // A tag does not hide a real constant of the same name either.
        let both = "const Tag = \"section\";\nreturn <Tag id=\"a\" />;\n";
        assert_eq!(string_constant(both, "Tag").as_deref(), Some("section"));
    }

    #[test]
    fn string_constants_with_a_type_or_passed_on() {
        for (src, name, want) in [
            ("TOPIC: str = \"a\"", "TOPIC", Some("a")),
            ("const Topic Name = \"a\"", "Topic", Some("a")),
            ("var Topic pkg.Name = \"a\"", "Topic", Some("a")),
            ("const (\n\tFirst Name = \"a\"\n\tTopic Name = \"b\"\n)", "Topic", Some("b")),
            ("const (\n\tA = 1\n)\n\tTopic Name = \"b\"", "Topic", None),
            ("prefix = \"/a\"\nmount(r, prefix=prefix)", "prefix", Some("/a")),
            ("const title = \"a\";\n<H title={title} />", "title", Some("a")),
            ("x = \"a\"\nx = x + \"b\"", "x", None),
            ("x = \"a\"\nx = load()", "x", None),
        ] {
            assert_eq!(string_constant(src, name).as_deref(), want, "{src}");
        }
    }
}
