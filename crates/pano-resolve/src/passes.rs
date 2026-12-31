//! Deterministic 5-pass typed resolution pipeline (`pano-resolve::passes`).
//!
//! - **Pass 0 (Hard Negative Gates):** filters language keywords, primitive types, empty/noise
//!   names, stdlib receiver noise, and self-loop noise.
//! - **Pass 1 (Exact & Import-Directed Resolution):** resolves relative imports, workspace/package
//!   imports (`DiscoveredPackage`), and transitive re-exports -> exact `NodeId` (`confidence = 100`).
//! - **Pass 2 (Receiver / Type & Hierarchy Resolution):** resolves `Extends`/`Implements`,
//!   `this`/`self`/`super`, receiver type hints from signatures/instantiations, and member
//!   containment (`confidence = 90..=95`), tagging interface/trait dispatch with `EdgeFlags::DYNAMIC`.
//! - **Receiver gate (Passes 1, 3 and 5):** a method name that standard libraries share (`map`,
//!   `get`, ...) binds only when the receiver names, or is typed as, the owner of the candidate.
//!   Otherwise the call is recorded in `unresolved_refs` and no edge is emitted.
//! - **Pass 3 (Same-File & Same-Package Exact Match):** resolves unique symbols in the same file
//!   (`confidence = 90`) or same `PackageId` (`confidence = 80`), preferring exported definitions
//!   and matching `NodeKind`/arity while enforcing test-isolation.
//! - **Pass 4 (Declarative Framework & Cross-Tier Contract Synthesis):** runs
//!   [`pano_contracts::ContractEngine`] gated by discovered dependencies, `.panograph/frameworks/*.toml`,
//!   and custom escape hatches -> emits `contracts` rows and `EdgeFlags::CROSS_TIER | EdgeFlags::SYNTHESIZED`
//!   edges linking HTTP/gRPC/SQL/migration/topic/env/DI producers & consumers.
//! - **Pass 4b (Dynamic Dispatch):** [`crate::synthesizers`] link event listeners, function-typed
//!   fields, template arguments, untyped parameters, Swift/Objective-C selectors, store actions
//!   and CommonJS mixins -> `EdgeFlags::SYNTHESIZED | EdgeFlags::DYNAMIC` edges with metadata.
//! - **Pass 5 (Roaring Package-Scope Bitmap-Gated Global Fallback):** probes the global name table
//!   strictly gated by `RoaringBitmap` visibility, language, kind, and test-isolation masks;
//!   ambiguous matches (`>3` candidates or multi-package ties) stay in `unresolved_refs`.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;

use pano_contracts::{
    ContractEngine, ContractLink, ContractLinkKind, ContractRole, DependencySet, DriftWarning,
    EmittedContract, FileFacts, ImportBinding, ValueRead, analyze_contracts, parse_http_contract_key,
};
use pano_core::{
    CallKind, ContractKind, EdgeFlags, EdgeKind, FileId, IdNamespace, NodeId, NodeIdAllocator,
    NodeKind, PackageId, ProvenanceTier,
};
use pano_extract::{ExtractedFile, ExtractedNode, ExtractedRef};
use pano_storage::cg_format::{
    NODE_FLAG_DEFAULT_EXPORT, NODE_FLAG_ENTRYPOINT, NODE_FLAG_EXPORTED, NODE_FLAG_TEST,
    NODE_FLAG_VALIDATED_MAY, NODE_FLAG_VALIDATED_MUST,
};
use pano_storage::{ContractRecord, EdgeMetaRecord, NodeRecord, UnresolvedRefRecord};
use pano_workspace::DiscoveredPackage;
use serde::{Deserialize, Serialize};

use crate::aliases::WorkspaceTsAliases;
use crate::package_links::PackageLinks;
use crate::read_deps::{LangFamily, ReadDep, ReadDepRecorder, canonical_contract_dep_key};
use crate::receiver::{
    CallShape, is_common_method_name, is_initials_of, is_js_builtin, is_own_type_receiver,
    may_name_type, names_type, receiver_tail,
};
use crate::source_facts::SourceFacts;
use crate::synthesizers::link::link_all;
use crate::synthesizers::{Anchors, add_uses};
use crate::{Result, compute_node_flags, compute_sig_hash, language_to_u8};

/// Maximum candidate count allowed before Pass 5 refuses to emit speculative edges.
pub(crate) const PASS5_MAX_AMBIGUOUS_CANDIDATES: usize = 3;

/// Maximum depth for transitive barrel re-export resolution.
pub(crate) const MAX_REEXPORT_DEPTH: usize = 4;

/// A symbol node that already has its deterministic [`NodeId`] allocated.
#[derive(Debug, Clone)]
pub struct AllocatedSymbol {
    pub nid: NodeId,
    pub semantic_hash: [u8; 16],
    pub file_id: FileId,
    pub pkg_id: PackageId,
    pub lang_code: u8,
    pub flags: u32,
    pub arity: u8,
    pub sig_hash: u64,
    pub local_key: String,
    pub kind: NodeKind,
    pub name: String,
    pub qualified_name: String,
    pub signature: Option<String>,
    pub docstring: Option<String>,
    pub start_line: u32,
    pub end_line: u32,
    pub start_col: u16,
    pub end_col: u16,
    pub is_exported: bool,
    pub is_test: bool,
    pub parent_key: Option<String>,
    pub decorators: Vec<String>,
}

impl AllocatedSymbol {
    /// Convert into an immutable [`NodeRecord`] for `graph.cg` / `delta.cg`.
    #[must_use]
    pub fn to_node_record(&self) -> NodeRecord {
        NodeRecord {
            nid: self.nid,
            file_id: self.file_id,
            pkg_id: self.pkg_id,
            kind: self.kind,
            lang: self.lang_code,
            flags: self.flags,
            arity: self.arity,
            start_line: self.start_line,
            end_line: self.end_line,
            name: self.name.clone(),
            qualified_name: self.qualified_name.clone(),
        }
    }

    /// Construct from an [`ExtractedNode`] and its allocated `(nid, semantic_hash)`.
    #[must_use]
    pub fn from_extracted(
        node: &ExtractedNode,
        nid: NodeId,
        semantic_hash: [u8; 16],
        file_id: FileId,
        pkg_id: PackageId,
        lang_code: u8,
    ) -> Self {
        Self {
            nid,
            semantic_hash,
            file_id,
            pkg_id,
            lang_code,
            flags: compute_node_flags(node),
            arity: u8::try_from(node.arity).unwrap_or(255),
            sig_hash: compute_sig_hash(node),
            local_key: node.local_key.clone(),
            kind: node.kind,
            name: node.name.clone(),
            qualified_name: node.qualified_name.clone(),
            signature: node.signature.clone(),
            docstring: node.docstring.clone(),
            start_line: node.span.start_line,
            end_line: node.span.end_line,
            start_col: node.span.start_col,
            end_col: node.span.end_col,
            is_exported: node.is_exported,
            is_test: node.is_test,
            parent_key: node.parent_key.clone(),
            decorators: node.decorators.clone(),
        }
    }
}

/// Complete per-file input to [`resolve_workspace`].
#[derive(Debug, Clone)]
pub struct ResolvedFileInput {
    pub file_id: FileId,
    pub pkg_id: PackageId,
    pub rel_path: String,
    pub language: String,
    pub lang_code: u8,
    pub is_test_file: bool,
    pub nodes: Vec<AllocatedSymbol>,
    /// Mapping from every extracted `local_key` (including deduplicated keys) to `NodeId`.
    pub local_key_map: HashMap<String, NodeId>,
    pub refs: Vec<ExtractedRef>,
    pub file_facts: FileFacts,
    /// Facts read from the source text (empty for files loaded back from the index).
    pub source: SourceFacts,
}

impl ResolvedFileInput {
    /// Construct from an [`ExtractedFile`] plus its pre-allocated deduplicated nodes and key map.
    #[must_use]
    pub fn from_extracted(
        file_id: FileId,
        pkg_id: PackageId,
        extracted: &ExtractedFile,
        nodes: Vec<AllocatedSymbol>,
        local_key_map: HashMap<String, NodeId>,
    ) -> Self {
        let lang_code = language_to_u8(&extracted.language);
        let is_test_file = is_test_file(&extracted.rel_path, &nodes);
        let mut facts = extracted.file_facts.clone();
        facts.file_id = file_id;
        Self {
            file_id,
            pkg_id,
            rel_path: extracted.rel_path.clone(),
            language: extracted.language.clone(),
            lang_code,
            is_test_file,
            nodes,
            local_key_map,
            refs: extracted.refs.clone(),
            file_facts: facts,
            source: SourceFacts::default(),
        }
    }

    /// Attach the facts that need the source text itself. `anchors` holds the synthesizer keys
    /// that are known so far.
    #[must_use]
    pub fn with_source(mut self, source: &[u8], anchors: &Anchors) -> Self {
        self.source = SourceFacts::collect(&self.language, source);
        add_uses(&self.language, source, anchors, &mut self.source.synth);
        self
    }
}

/// A resolved directed edge emitted by Passes 1–5 (or structural `Contains`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEdge {
    pub src: NodeId,
    pub dst: NodeId,
    pub kind: EdgeKind,
    pub callsite_line: u32,
    pub col: u16,
    pub flags: EdgeFlags,
    /// Resolution confidence on a `0..=100` scale.
    pub confidence: u8,
    /// Pass number that produced this edge (`0` = structural containment, `1..=5` = resolver pass).
    pub pass: u8,
    pub meta: Option<EdgeMetaRecord>,
}

/// An unresolved reference persisted to `unresolved_refs` (never speculative garbage).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnresolvedOutcome {
    pub from_nid: NodeId,
    pub file_id: FileId,
    pub language: u8,
    pub reference_kind: u8,
    pub line: u32,
    pub col: u16,
    pub status: u8,
    pub reference_name: String,
    pub name_tail: String,
    pub candidates: Option<String>,
}

impl UnresolvedOutcome {
    /// Convert to [`UnresolvedRefRecord`] for SQLite persistence.
    #[must_use]
    pub fn to_record(&self) -> UnresolvedRefRecord {
        UnresolvedRefRecord {
            from_nid: self.from_nid,
            file_id: self.file_id,
            language: self.language,
            reference_kind: self.reference_kind,
            line: self.line,
            col: self.col,
            status: self.status,
            reference_name: self.reference_name.clone(),
            name_tail: self.name_tail.clone(),
            candidates: self.candidates.clone(),
        }
    }
}

/// Per-pass counts returned by [`resolve_workspace`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolutionStats {
    pub contains_edges: usize,
    pub pass0_filtered: usize,
    pub pass1_resolved: usize,
    pub pass2_resolved: usize,
    pub pass3_resolved: usize,
    pub pass4_contract_edges: usize,
    pub pass5_resolved: usize,
    pub unresolved_count: usize,
    pub ambiguous_dropped_count: usize,
    pub synthesized_edges: usize,
}

/// Full deterministic output of running the 5-pass resolver over a workspace (or dirty subset).
#[derive(Debug, Clone, Default)]
pub struct ResolutionOutput {
    pub edges: Vec<ResolvedEdge>,
    pub unresolved_refs: Vec<UnresolvedOutcome>,
    pub contracts: Vec<ContractRecord>,
    pub contract_links: Vec<ContractLink>,
    pub drift_warnings: Vec<DriftWarning>,
    pub active_pack_ids: Vec<String>,
    /// Additional nodes materialized during resolution (e.g. Pass 4 HTTP `NodeKind::Route` nodes).
    pub synthesized_nodes: Vec<AllocatedSymbol>,
    /// Recorded Salsa read-dependency hashes per resolved file (persisted to `file_deps`).
    pub file_deps: HashMap<FileId, Vec<i64>>,
    pub stats: ResolutionStats,
}

/// Check Pass 0 hard negative gates for a single extracted reference.
///
/// Returns `true` if the reference is deterministic noise (empty name, language keyword,
/// primitive scalar type, or stdlib global singleton call) and should be dropped before Pass 1.
#[must_use]
pub fn is_hard_negative_ref(eref: &ExtractedRef, language: &str) -> bool {
    let target = eref.target_name.trim();
    if target.is_empty() || target.len() > 256 {
        return true;
    }

    // Import/export specifiers can contain path punctuation and relative dots.
    if matches!(eref.edge_kind, EdgeKind::Imports | EdgeKind::Exports) {
        return target.chars().all(|c| c.is_whitespace());
    }

    // Pure punctuation or numeric literal noise.
    if target
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b',' | b';' | b':' | b'(' | b')'))
    {
        return true;
    }

    if is_language_keyword(target, language)
        && !(target == "default"
            && eref.receiver.is_some()
            && matches!(
                language,
                "typescript" | "tsx" | "javascript" | "jsx" | "arkts" | "svelte" | "vue" | "astro"
            ))
    {
        return true;
    }

    // `Ok(..)` is `Result::Ok`, whatever enum of the workspace has a variant of that name.
    if language == "rust" && eref.receiver.is_none() && matches!(target, "Ok" | "Err" | "Some" | "None") {
        return true;
    }

    if is_primitive_type(target) {
        return true;
    }

    // Known builtin global singleton receivers (never user-defined cross-file symbols).
    if let Some(recv) = eref.receiver.as_deref() {
        let base_recv = recv.split(['.', ':']).next().unwrap_or(recv);
        if matches!(
            base_recv,
            "console" | "Math" | "JSON" | "Object" | "Array" | "Reflect" | "Intl" | "Number" | "String"
        ) {
            return true;
        }
    }

    false
}

/// Automatically discover framework/ecosystem dependencies from manifests, imports, and overrides
/// to drive `O(active_packs)` gating in [`pano_contracts::ContractEngine`].
#[must_use]
pub fn discover_dependencies(
    repo_root: &Path,
    packages: &[DiscoveredPackage],
    files: &[ResolvedFileInput],
    extra_deps: &[String],
) -> DependencySet {
    let mut deps = DependencySet::new();

    for extra in extra_deps {
        deps.add_dep(extra);
    }

    let mut manifest_dirs: BTreeSet<String> = BTreeSet::new();
    manifest_dirs.insert(String::new());
    for pkg in packages {
        manifest_dirs.insert(pkg.root_path.clone());
    }

    for rel_dir in manifest_dirs {
        let dir = if rel_dir.is_empty() {
            repo_root.to_path_buf()
        } else {
            repo_root.join(&rel_dir)
        };
        collect_package_json_deps(&dir.join("package.json"), &mut deps);
        collect_cargo_toml_deps(&dir.join("Cargo.toml"), &mut deps);
        collect_go_mod_deps(&dir.join("go.mod"), &mut deps);
        collect_pyproject_deps(&dir.join("pyproject.toml"), &mut deps);
        collect_requirements_deps(&dir.join("requirements.txt"), &mut deps);
    }

    // Also harvest imported top-level package names from extracted `FileFacts.imports`
    // so repos without external manifests (or single-file microservices) still activate packs.
    for file in files {
        add_imported_dependencies(&mut deps, file.file_facts.imports.iter().map(|i| i.module_path.as_str()));
    }

    deps
}

/// Add the packages behind the module paths `modules`.
pub(crate) fn add_imported_dependencies<'m>(
    deps: &mut DependencySet,
    modules: impl Iterator<Item = &'m str>,
) {
        for module in modules {
            let raw = module.trim().trim_matches('"').trim_matches('\'');
            if raw.is_empty() || raw.starts_with('.') || raw.starts_with('/') {
                continue;
            }
            deps.add_dep(raw);
            // Add top-level package/module prefix too (e.g., `next/navigation` -> `next`,
            // `fastapi.routing` -> `fastapi`, `axum::routing` -> `axum`).
            if let Some(head) = raw.split(['/', '.', ':']).next()
                && !head.is_empty()
                && !head.starts_with('@')
            {
                deps.add_dep(head);
            }
            if raw.starts_with('@') {
                let mut parts = raw.split('/');
                if let (Some(scope), Some(name)) = (parts.next(), parts.next()) {
                    deps.add_dep(format!("{scope}/{name}"));
                }
            }
        }
}

/// Run the full deterministic 5-pass typed resolution pipeline across `files`.
///
/// - When `target_files` is `None`, resolves all files in `files`.
/// - When `target_files` is `Some(dirty_set)`, indexes every symbol across `files` for target
///   visibility while re-resolving ONLY references originating from `dirty_set`.
/// - `preserved_contracts` optionally supplies persisted [`EmittedContract`] rows from untouched
///   files during incremental sync so Pass 4 cross-tier linking stays globally consistent without
///   re-parsing untouched files.
pub fn resolve_workspace(
    repo_root: &Path,
    packages: &[DiscoveredPackage],
    files: &[ResolvedFileInput],
    target_files: Option<&HashSet<FileId>>,
    extra_deps: &[String],
    preserved_contracts: Option<&[EmittedContract]>,
) -> Result<ResolutionOutput> {
    let mut occupied: HashSet<u32> = HashSet::new();
    for file in files {
        for sym in &file.nodes {
            occupied.insert(sym.nid.raw());
        }
    }
    let mut allocator =
        NodeIdAllocator::with_state(IdNamespace::Base, occupied, HashMap::new());
    resolve_workspace_with_allocator(
        repo_root,
        packages,
        files,
        extra_deps,
        &ResolveScope {
            target_files,
            preserved_contracts,
            ..ResolveScope::default()
        },
        &mut allocator,
    )
}

/// (file, line, key) of a producer contract -> the node that the index stores for it.
pub(crate) type StoredContractNodes = HashMap<(FileId, u32, String), NodeId>;

/// Which files a resolver run covers. The default is the whole workspace.
#[derive(Default)]
pub(crate) struct ResolveScope<'a> {
    /// See [`resolve_workspace`].
    pub(crate) target_files: Option<&'a HashSet<FileId>>,
    /// See [`resolve_workspace`].
    pub(crate) preserved_contracts: Option<&'a [EmittedContract]>,
    /// Nodes that the index stores for the preserved contracts. The imports of an unchanged file
    /// are not loaded, so its handlers in other files cannot be resolved again.
    pub(crate) stored_nodes: Option<&'a StoredContractNodes>,
    /// Synthesizer keys that too many files share; `None` when the run sees every file and can
    /// count them itself.
    pub(crate) oversized_keys: Option<&'a HashSet<String>>,
    /// Framework packs that the whole workspace activates. A run over a part of it sees only a
    /// part of the imports that activate them.
    pub(crate) active_packs: &'a [String],
    /// Files, known by path only, that a module path in a router mount could mean.
    pub(crate) namesakes: &'a [FileFacts],
    /// Nested repository prefixes for scoping stateful escape hatches (NestJS global prefix,
    /// SQL migration timelines) inside umbrella polyrepo indexes.
    pub(crate) repo_prefixes: &'a [String],
}

pub(crate) fn resolve_workspace_with_allocator(
    repo_root: &Path,
    packages: &[DiscoveredPackage],
    files: &[ResolvedFileInput],
    extra_deps: &[String],
    scope: &ResolveScope<'_>,
    allocator: &mut NodeIdAllocator,
) -> Result<ResolutionOutput> {
    let &ResolveScope {
        target_files,
        preserved_contracts,
        stored_nodes,
        oversized_keys,
        active_packs,
        namesakes,
        repo_prefixes,
    } = scope;
    let idx = WorkspaceIndex::build(repo_root, packages, files);
    let mut out = ResolutionOutput::default();

    // Dedup map keyed by (src, dst, kind, callsite_line) keeping highest confidence / merged flags.
    let mut edge_map: BTreeMap<(NodeId, NodeId, EdgeKind, u32), ResolvedEdge> = BTreeMap::new();
    let mut insert_edge = |edge: ResolvedEdge| {
        if is_disallowed_self_loop(&edge, &idx) {
            return false;
        }
        let key = (edge.src, edge.dst, edge.kind, edge.callsite_line);
        match edge_map.get_mut(&key) {
            Some(existing) => {
                let (winner_prov, winner_ck) = if edge.confidence > existing.confidence {
                    (edge.flags.provenance(), edge.flags.call_kind())
                } else {
                    (existing.flags.provenance(), existing.flags.call_kind())
                };
                let single_bits = EdgeFlags::OBSERVED.bits()
                    | EdgeFlags::SYNTHESIZED.bits()
                    | EdgeFlags::DYNAMIC.bits()
                    | EdgeFlags::GUARDED.bits()
                    | EdgeFlags::CROSS_TIER.bits()
                    | EdgeFlags::VALIDATED_MUST.bits()
                    | EdgeFlags::VALIDATED_MAY.bits();
                let merged = (existing.flags.bits() | edge.flags.bits()) & single_bits;
                existing.flags = EdgeFlags::from_bits_truncate(merged)
                    .with_provenance(winner_prov)
                    .with_call_kind(winner_ck);
                if edge.confidence > existing.confidence {
                    existing.confidence = edge.confidence;
                    existing.pass = edge.pass;
                    if edge.meta.is_some() {
                        existing.meta = edge.meta;
                    }
                }
                false
            }
            None => {
                edge_map.insert(key, edge);
                true
            }
        }
    };

    // ------------------------------------------------------------------------
    // Structural `Contains` edges for target files
    // ------------------------------------------------------------------------
    for file in files {
        if !should_resolve_file(file.file_id, target_files) {
            continue;
        }
        let file_node = idx.file_node_by_file.get(&file.file_id).copied();
        for sym in &file.nodes {
            if matches!(sym.kind, NodeKind::File | NodeKind::Import | NodeKind::Export) {
                continue;
            }
            let parent_nid = sym
                .parent_key
                .as_deref()
                .and_then(|pk| file.local_key_map.get(pk).copied())
                .or(file_node);
            if let Some(parent) = parent_nid
                && parent != sym.nid
                && insert_edge(ResolvedEdge {
                    src: parent,
                    dst: sym.nid,
                    kind: EdgeKind::Contains,
                    callsite_line: sym.start_line,
                    col: sym.start_col,
                    flags: EdgeFlags::NONE
                        .with_provenance(ProvenanceTier::Extracted)
                        .with_call_kind(CallKind::Direct),
                    confidence: 100,
                    pass: 0,
                    meta: None,
                })
            {
                out.stats.contains_edges += 1;
            }
        }
    }

    // ------------------------------------------------------------------------
    // Pass 1: Resolve file imports, workspace/package imports & re-exports
    // ------------------------------------------------------------------------
    let (import_table, export_graph) = build_import_table(&idx, files);

    // Emit `EdgeKind::Imports` edges for target files from resolved `ImportFact`s.
    for file in files {
        if !should_resolve_file(file.file_id, target_files) {
            continue;
        }
        let Some(&from_file_nid) = idx.file_node_by_file.get(&file.file_id) else {
            continue;
        };
        if let Some(bindings) = import_table.get(&file.file_id) {
            for &(target_file_id, line) in &bindings.file_import_edges {
                if let Some(&target_file_nid) = idx.file_node_by_file.get(&target_file_id)
                    && target_file_nid != from_file_nid
                    && insert_edge(ResolvedEdge {
                        src: from_file_nid,
                        dst: target_file_nid,
                        kind: EdgeKind::Imports,
                        callsite_line: line,
                        col: 0,
                        flags: EdgeFlags::NONE
                            .with_provenance(ProvenanceTier::Extracted)
                            .with_call_kind(CallKind::ImportOrReexport),
                        confidence: 100,
                        pass: 1,
                        meta: None,
                    })
                {
                    out.stats.pass1_resolved += 1;
                }
            }
            for &(target_nid, line) in &bindings.symbol_import_edges {
                if target_nid != from_file_nid
                    && insert_edge(ResolvedEdge {
                        src: from_file_nid,
                        dst: target_nid,
                        kind: EdgeKind::Imports,
                        callsite_line: line,
                        col: 0,
                        flags: EdgeFlags::NONE
                            .with_provenance(ProvenanceTier::Extracted)
                            .with_call_kind(CallKind::ImportOrReexport),
                        confidence: 100,
                        pass: 1,
                        meta: None,
                    })
                {
                    out.stats.pass1_resolved += 1;
                }
            }
            for &(target_nid, line) in &bindings.symbol_export_edges {
                if target_nid != from_file_nid
                    && insert_edge(ResolvedEdge {
                        src: from_file_nid,
                        dst: target_nid,
                        kind: EdgeKind::Exports,
                        callsite_line: line,
                        col: 0,
                        flags: EdgeFlags::NONE
                            .with_provenance(ProvenanceTier::Extracted)
                            .with_call_kind(CallKind::ImportOrReexport),
                        confidence: 100,
                        pass: 1,
                        meta: None,
                    })
                {
                    out.stats.pass1_resolved += 1;
                }
            }
        }
    }

    // ------------------------------------------------------------------------
    // Pre-pass for Pass 2: Resolve `Extends` / `Implements` across ALL files
    // to build the type hierarchy map (`supertypes`, `subtypes`, `overrides`)
    // ------------------------------------------------------------------------
    let mut supertypes: HashMap<NodeId, Vec<NodeId>> = HashMap::new();
    let mut subtypes: HashMap<NodeId, Vec<NodeId>> = HashMap::new();
    for file in files {
        let bindings = import_table.get(&file.file_id);
        for eref in &file.refs {
            if !matches!(eref.edge_kind, EdgeKind::Extends | EdgeKind::Implements) {
                continue;
            }
            if is_hard_negative_ref(eref, &file.language) {
                continue;
            }
            let Some(from_nid) = resolve_from_nid(file, &idx, &eref.from_key) else {
                continue;
            };
            if let Some(target_nid) = resolve_type_name(
                &idx,
                file,
                bindings,
                &eref.target_name,
                eref.receiver.as_deref(),
            ) && target_nid != from_nid
                && is_type_target(&idx, file, bindings, eref, target_nid)
            {
                supertypes.entry(from_nid).or_default().push(target_nid);
                subtypes.entry(target_nid).or_default().push(from_nid);
            }
        }
    }
    for v in supertypes.values_mut() {
        v.sort();
        v.dedup();
    }
    for v in subtypes.values_mut() {
        v.sort();
        v.dedup();
    }

    // Emit `Overrides` edges for methods in target files whose parent type extends/implements
    // a supertype defining a method with the same name.
    for file in files {
        if !should_resolve_file(file.file_id, target_files) {
            continue;
        }
        for sym in &file.nodes {
            if sym.kind != NodeKind::Method {
                continue;
            }
            let Some(owner_nid) = find_enclosing_type_for_sym(&idx, file, sym) else {
                continue;
            };
            if let Some(super_method) =
                find_member_in_supertypes(&idx, &supertypes, owner_nid, &sym.name)
                && super_method != sym.nid
                && insert_edge(ResolvedEdge {
                    src: sym.nid,
                    dst: super_method,
                    kind: EdgeKind::Overrides,
                    callsite_line: sym.start_line,
                    col: sym.start_col,
                    flags: EdgeFlags::NONE
                        .with_provenance(ProvenanceTier::Inferred)
                        .with_call_kind(CallKind::Method),
                    confidence: 85,
                    pass: 2,
                    meta: None,
                })
            {
                out.stats.pass2_resolved += 1;
            }
        }
    }

    // ------------------------------------------------------------------------
    // Passes 0 -> 1 -> 2 -> 3 -> 5 per reference in target files
    // ------------------------------------------------------------------------
    let all_type_hints: HashMap<FileId, FileTypeHints> = files
        .iter()
        .map(|f| (f.file_id, extract_file_receiver_type_hints(f)))
        .collect();
    let var_type_nids = build_var_type_nids(&idx, files, &import_table, &all_type_hints);
    let mut unresolved_dedup: BTreeSet<(NodeId, u8, u32, String)> = BTreeSet::new();

    for file in files {
        if !should_resolve_file(file.file_id, target_files) {
            continue;
        }
        let bindings = import_table.get(&file.file_id);
        let type_hints = &all_type_hints[&file.file_id];

        for read in &file.file_facts.value_reads {
            let Some(from_nid) = resolve_from_nid(file, &idx, &read.from_key) else {
                continue;
            };
            let caller_is_test =
                file.is_test_file || idx.node_by_id.get(&from_nid).is_some_and(|n| n.is_test);
            match resolve_value_read(
                &idx,
                file,
                bindings,
                &export_graph,
                &supertypes,
                type_hints,
                &var_type_nids,
                read,
                from_nid,
                caller_is_test,
            ) {
                ValueTarget::Variable(dst, pass) => {
                    let same_file = idx
                        .node_by_id
                        .get(&dst)
                        .is_some_and(|s| s.file_id == file.file_id);
                    let (prov, conf) = if pass == 1 {
                        (ProvenanceTier::Extracted, 100)
                    } else if same_file {
                        (ProvenanceTier::Extracted, 95)
                    } else {
                        (ProvenanceTier::Inferred, 80)
                    };
                    if insert_edge(ResolvedEdge {
                        src: from_nid,
                        dst,
                        kind: EdgeKind::References,
                        callsite_line: read.line,
                        col: read.col,
                        flags: EdgeFlags::NONE
                            .with_provenance(prov)
                            .with_call_kind(CallKind::Direct),
                        confidence: conf,
                        pass,
                        meta: None,
                    }) {
                        if pass == 1 {
                            out.stats.pass1_resolved += 1;
                        } else {
                            out.stats.pass3_resolved += 1;
                        }
                    }
                }
                ValueTarget::Missing => {
                    let reference_name = match &read.receiver {
                        Some(recv) => format!("{recv}.{}", read.name),
                        None => read.name.clone(),
                    };
                    let kind = EdgeKind::References as u8;
                    if unresolved_dedup.insert((from_nid, kind, read.line, reference_name.clone())) {
                        out.unresolved_refs.push(UnresolvedOutcome {
                            from_nid,
                            file_id: file.file_id,
                            language: file.lang_code,
                            reference_kind: kind,
                            line: read.line,
                            col: read.col,
                            status: 1,
                            reference_name,
                            name_tail: read.name.clone(),
                            candidates: None,
                        });
                    }
                }
                ValueTarget::NoVariable => {}
            }
        }

        let shadowed_set: HashSet<(u32, u16, &str)> = file
            .file_facts
            .shadowed_names
            .iter()
            .map(|(line, col, name)| (*line, *col, name.as_str()))
            .collect();

        for eref in &file.refs {
            // --- Pass 0: Hard Negative Gate ---
            if is_hard_negative_ref(eref, &file.language) {
                out.stats.pass0_filtered += 1;
                continue;
            }

            let Some(from_nid) = resolve_from_nid(file, &idx, &eref.from_key) else {
                continue;
            };
            let caller_is_test = file.is_test_file
                || idx
                    .node_by_id
                    .get(&from_nid)
                    .is_some_and(|n| n.is_test);

            // P2-1: A bare call whose name is lexically shadowed by an enclosing local
            // parameter, variable, `catch` binding, or local function must never resolve to an
            // imported or global symbol of the same name.
            let has_scoped_named_import = bindings.is_some_and(|b| {
                b.scoped_named_bindings.iter().any(|(win, local, _)| {
                    win.contains(eref.line, Some(eref.col)) && local == &eref.target_name
                })
            });
            if eref.receiver.is_none()
                && eref.edge_kind == EdgeKind::Calls
                && !has_scoped_named_import
                && shadowed_set.contains(&(eref.line, eref.col, eref.target_name.as_str()))
            {
                if let Some(caller_sym) = idx.node_by_id.get(&from_nid)
                    && let Some(cands) = idx
                        .by_file_and_name
                        .get(&(file.file_id, eref.target_name.clone()))
                {
                    let local_nested = cands.iter().copied().find(|&nid| {
                        nid != from_nid
                            && idx.node_by_id.get(&nid).is_some_and(|s| {
                                s.kind == NodeKind::Function
                                    && s.start_line >= caller_sym.start_line
                                    && s.end_line <= caller_sym.end_line
                            })
                    });
                    if let Some(dst_nid) = local_nested {
                        let (stamped_flags, conf) = stamp_resolved_edge_flags(
                            eref.flags,
                            eref.edge_kind,
                            eref.receiver.as_deref(),
                            idx.node_by_id.get(&dst_nid).copied(),
                            ProvenanceTier::Extracted,
                            95,
                        );
                        if insert_edge(ResolvedEdge {
                            src: from_nid,
                            dst: dst_nid,
                            kind: eref.edge_kind,
                            callsite_line: eref.line,
                            col: eref.col,
                            flags: stamped_flags,
                            confidence: conf,
                            pass: 3,
                            meta: None,
                        }) {
                            out.stats.pass3_resolved += 1;
                        }
                    }
                }
                continue;
            }

            // `LIMIT.load()` also reads `LIMIT`. Languages with `value_reads` report it there.
            if let Some(dst) = receiver_variable(&idx, file, type_hints, eref, from_nid) {
                insert_edge(ResolvedEdge {
                    src: from_nid,
                    dst,
                    kind: EdgeKind::References,
                    callsite_line: eref.line,
                    col: eref.col,
                    flags: EdgeFlags::NONE
                        .with_provenance(ProvenanceTier::Inferred)
                        .with_call_kind(CallKind::Direct),
                    confidence: 80,
                    pass: 3,
                    meta: None,
                });
            }

            // --- Pass 1: Exact & Import-Directed Resolution (confidence = 100) ---
            if let Some((dst_nid, flags)) = resolve_pass1(
                &idx,
                file,
                bindings,
                Some(&export_graph),
                &supertypes,
                type_hints,
                Some(&var_type_nids),
                eref,
                from_nid,
            ) {
                if let Some(recv) = eref.receiver.as_deref()
                    && let Some(bound) =
                        bindings.and_then(|b| b.lookup_named_at_pos(recv, eref.line, Some(eref.col)))
                {
                    for &bnid in bound {
                        if bnid != dst_nid
                            && bnid != from_nid
                            && var_type_nids.contains_key(&bnid)
                        {
                            insert_edge(ResolvedEdge {
                                src: from_nid,
                                dst: bnid,
                                kind: EdgeKind::References,
                                callsite_line: eref.line,
                                col: eref.col,
                                flags: EdgeFlags::NONE
                                    .with_provenance(ProvenanceTier::Extracted)
                                    .with_call_kind(CallKind::Direct),
                                confidence: 100,
                                pass: 1,
                                meta: None,
                            });
                            break;
                        }
                    }
                }
                if dst_nid != from_nid || eref.edge_kind == EdgeKind::Calls {
                    let combined = eref.flags | flags;
                    let (base_prov, base_conf) = if combined.contains(EdgeFlags::SYNTHESIZED) {
                        (ProvenanceTier::Inferred, 85)
                    } else {
                        (ProvenanceTier::Extracted, 100)
                    };
                    let (stamped_flags, conf) = stamp_resolved_edge_flags(
                        combined,
                        eref.edge_kind,
                        eref.receiver.as_deref(),
                        idx.node_by_id.get(&dst_nid).copied(),
                        base_prov,
                        base_conf,
                    );
                    if insert_edge(ResolvedEdge {
                        src: from_nid,
                        dst: dst_nid,
                        kind: eref.edge_kind,
                        callsite_line: eref.line,
                        col: eref.col,
                        flags: stamped_flags,
                        confidence: conf,
                        pass: 1,
                        meta: None,
                    }) {
                        out.stats.pass1_resolved += 1;
                    }
                    continue;
                }
            }

            // P2-7 / P2-2: An explicit named or default import from a resolved in-repo module
            // that does not export that name, OR a member call `M.ghost()` on an explicit
            // namespace import `import * as M from './m0'` whose module has no `ghost`, must
            // stay unresolved instead of guessing an unrelated symbol in another file.
            let is_missing_ns_member = eref.receiver.as_deref().is_some_and(|recv| {
                !shadowed_set.contains(&(eref.line, eref.col, recv))
                    && bindings.is_some_and(|b| {
                        b.lookup_namespace_at_pos(recv, eref.line, Some(eref.col))
                            .is_some_and(|tfs| !tfs.is_empty())
                    })
            });
            if is_missing_ns_member
                || (eref.receiver.is_none()
                    && file.source.call_shapes.of(&eref.target_name, eref.line)
                        != Some(CallShape::OnSelf)
                    && bindings.is_some_and(|b| {
                        b.is_missing_named_at_pos(&eref.target_name, eref.line, Some(eref.col))
                    }))
            {
                out.stats.unresolved_count += 1;
                let ref_name = full_ref_name(eref);
                let dedup_key = (from_nid, eref.edge_kind as u8, eref.line, ref_name.clone());
                if unresolved_dedup.insert(dedup_key) {
                    out.unresolved_refs.push(UnresolvedOutcome {
                        from_nid,
                        file_id: file.file_id,
                        language: file.lang_code,
                        reference_kind: eref.edge_kind as u8,
                        line: eref.line,
                        col: eref.col,
                        status: 1,
                        reference_name: ref_name,
                        name_tail: eref.target_name.clone(),
                        candidates: None,
                    });
                }
                continue;
            }

            // --- Pass 2: Receiver / Type & Hierarchy Resolution ---
            if let Some((dst_nid, conf, extra_flags)) = resolve_pass2(
                &idx,
                file,
                bindings,
                &supertypes,
                type_hints,
                eref,
                from_nid,
            ) {
                let combined = eref.flags | extra_flags;
                let (base_prov, base_conf) = if combined.contains(EdgeFlags::DYNAMIC) {
                    (ProvenanceTier::Ambiguous, 40)
                } else {
                    (ProvenanceTier::Inferred, conf.clamp(65, 85))
                };
                let (stamped_flags, final_conf) = stamp_resolved_edge_flags(
                    combined,
                    eref.edge_kind,
                    eref.receiver.as_deref(),
                    idx.node_by_id.get(&dst_nid).copied(),
                    base_prov,
                    base_conf,
                );
                if insert_edge(ResolvedEdge {
                    src: from_nid,
                    dst: dst_nid,
                    kind: eref.edge_kind,
                    callsite_line: eref.line,
                    col: eref.col,
                    flags: stamped_flags,
                    confidence: final_conf,
                    pass: 2,
                    meta: None,
                }) {
                    out.stats.pass2_resolved += 1;
                }
                continue;
            }

            // --- Pass 3: Same-File & Same-Package Exact Match ---
            if let Some((dst_nid, conf)) =
                resolve_pass3(&idx, file, bindings, type_hints, eref, from_nid, caller_is_test)
            {
                let same_file = conf >= 90
                    && idx
                        .node_by_id
                        .get(&dst_nid)
                        .is_some_and(|s| s.file_id == file.file_id);
                let (base_prov, base_conf) =
                    if same_file && !eref.flags.contains(EdgeFlags::SYNTHESIZED) {
                        (ProvenanceTier::Extracted, 95)
                    } else {
                        (ProvenanceTier::Inferred, conf.clamp(65, 85))
                    };
                let (stamped_flags, final_conf) = stamp_resolved_edge_flags(
                    eref.flags,
                    eref.edge_kind,
                    eref.receiver.as_deref(),
                    idx.node_by_id.get(&dst_nid).copied(),
                    base_prov,
                    base_conf,
                );
                if insert_edge(ResolvedEdge {
                    src: from_nid,
                    dst: dst_nid,
                    kind: eref.edge_kind,
                    callsite_line: eref.line,
                    col: eref.col,
                    flags: stamped_flags,
                    confidence: final_conf,
                    pass: 3,
                    meta: None,
                }) {
                    out.stats.pass3_resolved += 1;
                }
                continue;
            }

            // --- Pass 5: Package-Scope Gated Global Fallback ---
            // (Pass 4 cross-tier contracts run globally right below.)
            match resolve_pass5(&idx, file, bindings, type_hints, eref, from_nid, caller_is_test) {
                Pass5Outcome::Resolved { dst, confidence } => {
                    let ck = if eref.flags.contains(EdgeFlags::SYNTHESIZED) {
                        CallKind::Callback
                    } else {
                        CallKind::DynamicDispatch
                    };
                    let stamped_flags = eref
                        .flags
                        .with_provenance(ProvenanceTier::Ambiguous)
                        .with_call_kind(ck);
                    if insert_edge(ResolvedEdge {
                        src: from_nid,
                        dst,
                        kind: eref.edge_kind,
                        callsite_line: eref.line,
                        col: eref.col,
                        flags: stamped_flags,
                        confidence: confidence.clamp(20, 45),
                        pass: 5,
                        meta: None,
                    }) {
                        out.stats.pass5_resolved += 1;
                    }
                }
                Pass5Outcome::Ambiguous { candidate_qnames } => {
                    out.stats.ambiguous_dropped_count += 1;
                    out.stats.unresolved_count += 1;
                    let ref_name = full_ref_name(eref);
                    let dedup_key = (from_nid, eref.edge_kind as u8, eref.line, ref_name.clone());
                    if unresolved_dedup.insert(dedup_key) {
                        let cand_json = serde_json::to_string(&candidate_qnames).ok();
                        out.unresolved_refs.push(UnresolvedOutcome {
                            from_nid,
                            file_id: file.file_id,
                            language: file.lang_code,
                            reference_kind: eref.edge_kind as u8,
                            line: eref.line,
                            col: eref.col,
                            status: 1,
                            reference_name: ref_name,
                            name_tail: eref.target_name.clone(),
                            candidates: cand_json,
                        });
                    }
                }
                Pass5Outcome::Unresolved => {
                    // Do not record external third-party import specifiers as broken calls unless
                    // it's a relative import; still record unresolved refs for incremental re-link.
                    out.stats.unresolved_count += 1;
                    let ref_name = full_ref_name(eref);
                    let dedup_key = (from_nid, eref.edge_kind as u8, eref.line, ref_name.clone());
                    if unresolved_dedup.insert(dedup_key) {
                        let name_tail = if eref.edge_kind == EdgeKind::Imports {
                            format!("module:{}", eref.target_name)
                        } else {
                            eref.target_name.clone()
                        };
                        out.unresolved_refs.push(UnresolvedOutcome {
                            from_nid,
                            file_id: file.file_id,
                            language: file.lang_code,
                            reference_kind: eref.edge_kind as u8,
                            line: eref.line,
                            col: eref.col,
                            status: 1,
                            reference_name: ref_name,
                            name_tail,
                            candidates: None,
                        });
                    }
                }
            }
        }

        // Record unresolved original symbol names for aliased imports and re-exports
        // (e.g. `import { nm as z } from './t'`, Python `from t import nm as z`,
        // `export { nm as Again } from './t'`) so `impact::waiting_importers` wakes
        // this file if `nm` or `./t` is later restored.
        if let Some(&file_nid) = idx.file_node_by_file.get(&file.file_id) {
            for b in &file.file_facts.import_bindings {
                if b.local.starts_with("__import(") {
                    continue;
                }
                if let Some(target_files) = resolve_import_specifier(&idx, file, &b.module) {
                    let orig = if is_js_ts_family(file.lang_code) {
                        b.exported.as_deref().unwrap_or("default")
                    } else {
                        let Some(e) = b.exported.as_deref() else {
                            continue;
                        };
                        e
                    };
                    if orig == "*" {
                        continue;
                    }
                    let missing = export_graph.lookup(&idx, &target_files, orig).is_empty()
                        && !(file.language == "python"
                            && resolve_import_specifier(
                                &idx,
                                file,
                                &format!("{}.{orig}", b.module),
                            )
                            .is_some());
                    if missing {
                        let ref_name = format!("{}::{orig}", b.module);
                        let kind = EdgeKind::Imports as u8;
                        if unresolved_dedup.insert((file_nid, kind, 1, ref_name.clone())) {
                            out.unresolved_refs.push(UnresolvedOutcome {
                                from_nid: file_nid,
                                file_id: file.file_id,
                                language: file.lang_code,
                                reference_kind: kind,
                                line: 1,
                                col: 0,
                                status: 1,
                                reference_name: ref_name,
                                name_tail: format!("module:{orig}"),
                                candidates: None,
                            });
                        }
                    }
                } else {
                    let ref_name = b.module.clone();
                    let kind = EdgeKind::Imports as u8;
                    if unresolved_dedup.insert((file_nid, kind, 1, ref_name.clone())) {
                        out.unresolved_refs.push(UnresolvedOutcome {
                            from_nid: file_nid,
                            file_id: file.file_id,
                            language: file.lang_code,
                            reference_kind: kind,
                            line: 1,
                            col: 0,
                            status: 1,
                            reference_name: ref_name,
                            name_tail: format!("module:{}", b.module),
                            candidates: None,
                        });
                    }
                }
            }

            for rx in &file.file_facts.reexports {
                let Some(mod_path) = rx.module.as_deref() else {
                    continue;
                };
                if let Some(target_files) = resolve_import_specifier(&idx, file, mod_path) {
                    if rx.imported != "*"
                        && export_graph.lookup(&idx, &target_files, &rx.imported).is_empty()
                    {
                        let ref_name = format!("{mod_path}::{}", rx.imported);
                        let kind = EdgeKind::Exports as u8;
                        if unresolved_dedup.insert((file_nid, kind, rx.line, ref_name.clone())) {
                            out.unresolved_refs.push(UnresolvedOutcome {
                                from_nid: file_nid,
                                file_id: file.file_id,
                                language: file.lang_code,
                                reference_kind: kind,
                                line: rx.line,
                                col: 0,
                                status: 1,
                                reference_name: ref_name,
                                name_tail: format!("module:{}", rx.imported),
                                candidates: None,
                            });
                        }
                    }
                } else {
                    let ref_name = mod_path.to_owned();
                    let kind = EdgeKind::Imports as u8;
                    if unresolved_dedup.insert((file_nid, kind, rx.line, ref_name.clone())) {
                        out.unresolved_refs.push(UnresolvedOutcome {
                            from_nid: file_nid,
                            file_id: file.file_id,
                            language: file.lang_code,
                            reference_kind: kind,
                            line: rx.line,
                            col: 0,
                            status: 1,
                            reference_name: ref_name,
                            name_tail: format!("module:{mod_path}"),
                            candidates: None,
                        });
                    }
                }
            }

            if file.language == "python" {
                for imp in &file.file_facts.imports {
                    if imp.imported_names.iter().any(|n| n == "*")
                        && resolve_import_specifier(&idx, file, &imp.module_path).is_none()
                    {
                        let ref_name = imp.module_path.clone();
                        let kind = EdgeKind::Imports as u8;
                        if unresolved_dedup.insert((file_nid, kind, imp.line, ref_name.clone())) {
                            out.unresolved_refs.push(UnresolvedOutcome {
                                from_nid: file_nid,
                                file_id: file.file_id,
                                language: file.lang_code,
                                reference_kind: kind,
                                line: imp.line,
                                col: 0,
                                status: 1,
                                reference_name: ref_name,
                                name_tail: format!("module:{}", imp.module_path),
                                candidates: None,
                            });
                        }
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------------
    // Pass 3b: Pytest Fixture Injection (`@pytest.fixture` -> `test_*` / fixtures)
    // ------------------------------------------------------------------------
    synthesize_pytest_fixture_edges(
        files,
        &import_table,
        target_files,
        &mut insert_edge,
    );

    // ------------------------------------------------------------------------
    // Pass 4: Declarative Framework & Cross-Tier Contract Synthesis
    // ------------------------------------------------------------------------
    let mut deps = discover_dependencies(repo_root, packages, files, extra_deps);
    for pack in active_packs {
        deps.enable_pack(pack);
    }
    let mut engine = ContractEngine::with_defaults()?;
    let _ = engine.load_project_packs(repo_root)?;
    for pfx in repo_prefixes {
        let _ = engine.load_project_packs(&repo_root.join(pfx));
    }
    engine.set_repo_prefixes(repo_prefixes.to_vec());

    let (all_emitted, contract_links, drift_warnings, active_packs) =
        if let (Some(dirty), Some(preserved)) = (target_files, preserved_contracts) {
            // A prefix, its constant and the base URL of a client can be stated in an unchanged
            // file. Such files were read for their facts; their own contracts stay as stored.
            let mut facts: Vec<FileFacts> = files
                .iter()
                .filter(|f| dirty.contains(&f.file_id) || !f.file_facts.is_bare())
                .map(|f| f.file_facts.clone())
                .collect();
            let read: HashSet<FileId> = facts.iter().map(|f| f.file_id).collect();
            facts.extend(namesakes.iter().filter(|f| !read.contains(&f.file_id)).cloned());
            let mut dirty_eval = engine.evaluate(&facts, &deps);
            dirty_eval.contracts.retain(|c| dirty.contains(&c.file_id));
            let mut combined: Vec<EmittedContract> = preserved
                .iter()
                .filter(|c| !dirty.contains(&c.file_id))
                .cloned()
                .collect();
            combined.extend(dirty_eval.contracts);
            // Deterministic sort before linking.
            combined.sort_by(|a, b| {
                (
                    a.file_id,
                    a.line,
                    a.contract_type,
                    a.role,
                    &a.key,
                    &a.framework_id,
                )
                    .cmp(&(
                        b.file_id,
                        b.line,
                        b.contract_type,
                        b.role,
                        &b.key,
                        &b.framework_id,
                    ))
            });
            let report = analyze_contracts(&combined);
            (
                combined,
                report.links,
                report.drift_warnings,
                dirty_eval.active_pack_ids,
            )
        } else {
            let all_facts: Vec<FileFacts> = files.iter().map(|f| f.file_facts.clone()).collect();
            let eval = engine.evaluate(&all_facts, &deps);
            (
                eval.contracts,
                eval.links,
                eval.drift_warnings,
                eval.active_pack_ids,
            )
        };

    out.active_pack_ids = active_packs;
    out.drift_warnings = drift_warnings;

    // Track existing `NodeKind::Route` nodes per file (e.g. SvelteKit/Next.js/Python routes
    // extracted in `pano-extract`) so Pass 4 never emits duplicates for the same file+line/route.
    let mut existing_route_lines: HashSet<(FileId, u32)> = HashSet::new();
    let mut existing_route_names: HashSet<(FileId, String)> = HashSet::new();
    let mut file_meta_by_id: HashMap<FileId, (&ResolvedFileInput, Option<String>)> =
        HashMap::with_capacity(files.len());
    for file in files {
        let file_local_key = file
            .nodes
            .iter()
            .find(|n| n.kind == NodeKind::File)
            .map(|n| n.local_key.clone());
        file_meta_by_id.insert(file.file_id, (file, file_local_key));
        for sym in &file.nodes {
            if sym.kind == NodeKind::Route {
                existing_route_lines.insert((file.file_id, sym.start_line));
                existing_route_names.insert((file.file_id, sym.name.clone()));
            }
        }
    }

    // Persist `ContractRecord` rows (for target files when incremental, or all files when full)
    // and materialize `NodeKind::Route` nodes for HTTP `Producer` contracts (Express, Elysia,
    // FastAPI, Flask, Gin, Axum, Spring, custom TOML packs).
    let mut route_nodes = StoredContractNodes::new();
    for c in &all_emitted {
        if !should_resolve_file(c.file_id, target_files) {
            continue;
        }
        let pkg_id = idx
            .pkg_by_file
            .get(&c.file_id)
            .copied()
            .unwrap_or(PackageId::ROOT);
        let imports = RouteImports::of(c.file_id, &import_table, &file_meta_by_id);
        let mut nid = resolve_contract_endpoint(&idx, &export_graph, &imports, stored_nodes, c);

        if c.contract_type == ContractKind::Http
            && c.role == ContractRole::Producer
            && let Some((method, norm_path)) = parse_http_contract_key(&c.key)
            && let Some(&(file_input, ref file_local_key)) = file_meta_by_id.get(&c.file_id)
        {
            let route_name = format!("{method} {norm_path}");
            if !existing_route_lines.contains(&(c.file_id, c.line))
                && !existing_route_names.contains(&(c.file_id, route_name.clone()))
            {
                let qualified_name = format!("{}::route:{route_name}", file_input.rel_path);
                let alloc = allocator.allocate(
                    c.file_id,
                    NodeKind::Route,
                    &qualified_name,
                    0,
                );
                let route_nid = alloc.id;
                let mut route_flags = NODE_FLAG_EXPORTED | NODE_FLAG_ENTRYPOINT;
                if file_input.is_test_file {
                    route_flags |= NODE_FLAG_TEST;
                }
                let route_local_key =
                    format!("route:{}:{method}:{norm_path}:{}", file_input.rel_path, c.line);
                let route_sig_hash = u64::from_le_bytes([
                    alloc.raw_hash128[0],
                    alloc.raw_hash128[1],
                    alloc.raw_hash128[2],
                    alloc.raw_hash128[3],
                    alloc.raw_hash128[4],
                    alloc.raw_hash128[5],
                    alloc.raw_hash128[6],
                    alloc.raw_hash128[7],
                ]);
                out.synthesized_nodes.push(AllocatedSymbol {
                    nid: route_nid,
                    semantic_hash: alloc.raw_hash128,
                    file_id: c.file_id,
                    pkg_id: file_input.pkg_id,
                    lang_code: file_input.lang_code,
                    flags: route_flags,
                    arity: 0,
                    sig_hash: route_sig_hash,
                    local_key: route_local_key,
                    kind: NodeKind::Route,
                    name: route_name.clone(),
                    qualified_name,
                    signature: Some(route_name.clone()),
                    docstring: None,
                    start_line: c.line,
                    end_line: c.line,
                    start_col: 0,
                    end_col: 0,
                    is_exported: true,
                    is_test: file_input.is_test_file,
                    parent_key: file_local_key.clone(),
                    decorators: Vec::new(),
                });
                existing_route_lines.insert((c.file_id, c.line));
                existing_route_names.insert((c.file_id, route_name));

                if let Some(&file_nid) = idx.file_node_by_file.get(&c.file_id) {
                    if insert_edge(ResolvedEdge {
                        src: file_nid,
                        dst: route_nid,
                        kind: EdgeKind::Contains,
                        callsite_line: c.line,
                        col: 0,
                        flags: EdgeFlags::SYNTHESIZED
                            .with_provenance(ProvenanceTier::Inferred)
                            .with_call_kind(CallKind::CrossTier),
                        confidence: 85,
                        pass: 0,
                        meta: None,
                    }) {
                        out.stats.contains_edges += 1;
                    }
                }

                // Resolve handler symbol (same-file, Pass 1 imported symbol, same-package, or
                // enclosing non-file symbol) and emit a `Route -> Calls -> Handler` edge.
                let handler_nid = resolve_handler_in_other_file(&idx, &imports, c).or_else(|| {
                    resolve_route_handler_node(
                        &idx,
                        &export_graph,
                        imports.bindings,
                        c,
                        pkg_id,
                        route_nid,
                    )
                });
                if let Some(target_nid) = handler_nid {
                    if insert_edge(ResolvedEdge {
                        src: route_nid,
                        dst: target_nid,
                        kind: EdgeKind::Calls,
                        callsite_line: c.line,
                        col: 0,
                        flags: EdgeFlags::SYNTHESIZED
                            .with_provenance(ProvenanceTier::Inferred)
                            .with_call_kind(CallKind::CrossTier),
                        confidence: 85,
                        pass: 4,
                        meta: None,
                    }) {
                        out.stats.pass4_contract_edges += 1;
                    }
                }
                if nid.is_none()
                    || nid == idx.file_node_by_file.get(&c.file_id).copied()
                {
                    // A guess in another file is not stored: a sync would take it for the handler.
                    nid = handler_nid
                        .filter(|n| idx.node_by_id.get(n).is_some_and(|s| s.file_id == c.file_id))
                        .or(Some(route_nid));
                    route_nodes.extend(nid.map(|n| ((c.file_id, c.line, c.key.clone()), n)));
                }
            }
        }

        let meta_json = c.symbol_name.as_ref().map(|sym| {
            serde_json::json!({
                "symbol_name": sym,
                "framework_id": c.framework_id,
            })
            .to_string()
        });
        out.contracts.push(ContractRecord {
            file_id: c.file_id,
            contract_type: c.contract_type,
            key: c.key.clone(),
            role: c.role as u8,
            seq_order: c.seq_order.map(i64::from),
            line: c.line,
            pkg_id,
            nid,
            confidence: 90,
            flags: 0,
            source_tag: Some(c.framework_id.clone()),
            meta_json,
        });
    }

    // Emit cross-tier `ContractLink` edges (`EdgeFlags::CROSS_TIER | EdgeFlags::SYNTHESIZED`).
    for link in &contract_links {
        let imports = RouteImports::of(link.from.file_id, &import_table, &file_meta_by_id);
        // A route without a named handler is its own endpoint, not the file around it.
        let route = route_nodes.get(&(link.from.file_id, link.from.line, link.from.key.clone()));
        let is_file = |n: &NodeId| idx.file_node_by_file.get(&link.from.file_id) == Some(n);
        let Some(from_contract_nid) =
            resolve_contract_endpoint(&idx, &export_graph, &imports, stored_nodes, &link.from)
                .filter(|n| !is_file(n))
                .or_else(|| route.copied())
                .or_else(|| resolve_contract_node(&idx, &export_graph, &link.from))
        else {
            continue;
        };
        let Some(to_contract_nid) = resolve_contract_node(&idx, &export_graph, &link.to) else {
            continue;
        };
        if from_contract_nid == to_contract_nid {
            continue;
        }

        let (src, dst, src_file_id, line, edge_kind, extra_flags) = match link.link_kind {
            ContractLinkKind::ProducerToConsumer => match link.contract_type {
                ContractKind::Http
                | ContractKind::Grpc
                | ContractKind::GraphQl
                | ContractKind::Ws => {
                    // Consumer (client fetch / RPC call) -> Producer (server route / handler).
                    let extra = if link.from.is_di_binding() {
                        EdgeFlags::DYNAMIC
                    } else {
                        EdgeFlags::NONE
                    };
                    (
                        to_contract_nid,
                        from_contract_nid,
                        link.to.file_id,
                        link.to.line,
                        EdgeKind::Calls,
                        extra,
                    )
                }
                ContractKind::Env => {
                    // Consumer reading env var -> Producer (.env definition).
                    (
                        to_contract_nid,
                        from_contract_nid,
                        link.to.file_id,
                        link.to.line,
                        EdgeKind::References,
                        EdgeFlags::NONE,
                    )
                }
                ContractKind::Topic | ContractKind::Temporal => {
                    // Publisher -> Subscriber / Worker.
                    (
                        from_contract_nid,
                        to_contract_nid,
                        link.from.file_id,
                        link.from.line,
                        EdgeKind::Calls,
                        EdgeFlags::NONE,
                    )
                }
                ContractKind::OpenApi | ContractKind::Table | ContractKind::Migration => {
                    let extra = if link.from.is_di_binding() {
                        EdgeFlags::DYNAMIC
                    } else {
                        EdgeFlags::NONE
                    };
                    (
                        to_contract_nid,
                        from_contract_nid,
                        link.to.file_id,
                        link.to.line,
                        EdgeKind::References,
                        extra,
                    )
                }
            },
            ContractLinkKind::SchemaToConsumer => {
                // SQL query consumer -> Schema definition (`CREATE TABLE` / ORM model).
                (
                    to_contract_nid,
                    from_contract_nid,
                    link.to.file_id,
                    link.to.line,
                    EdgeKind::References,
                    EdgeFlags::NONE,
                )
            }
            ContractLinkKind::SchemaToMigration | ContractLinkKind::MigrationSequence => (
                from_contract_nid,
                to_contract_nid,
                link.from.file_id,
                link.from.line,
                EdgeKind::References,
                EdgeFlags::NONE,
            ),
        };

        let dst_file_id = idx
            .node_by_id
            .get(&dst)
            .map(|n| n.file_id)
            .unwrap_or(link.from.file_id);
        if !should_resolve_file(src_file_id, target_files)
            && !should_resolve_file(dst_file_id, target_files)
        {
            continue;
        }

        let meta = EdgeMetaRecord {
            metadata_json: serde_json::json!({
                "contract_type": link.contract_type.as_str(),
                "contract_key": cross_tier_key(link),
                "link_kind": link.link_kind,
                "from_framework": link.from.framework_id,
                "to_framework": link.to.framework_id,
            })
            .to_string(),
            synth_by: Some(format!("pano-contracts:{}", link.from.framework_id)),
            registered_at: Some(src_file_id),
        };

        for dst in std::iter::once(dst).chain(view_method(&idx, link, dst)) {
            let ct_conf = if extra_flags.contains(EdgeFlags::DYNAMIC) {
                75
            } else {
                80
            };
            if insert_edge(ResolvedEdge {
                src,
                dst,
                kind: edge_kind,
                callsite_line: line,
                col: 0,
                flags: (EdgeFlags::CROSS_TIER | EdgeFlags::SYNTHESIZED | extra_flags)
                    .with_provenance(ProvenanceTier::Inferred)
                    .with_call_kind(CallKind::CrossTier),
                confidence: ct_conf,
                pass: 4,
                meta: Some(meta.clone()),
            }) {
                out.stats.pass4_contract_edges += 1;
            }
        }
    }

    // A Django class-based view runs its method for the verb of the request (`View.dispatch`).
    if out.active_pack_ids.iter().any(|id| id == DJANGO_PACK_ID) {
        for file in files {
            if file.language != "python" || !should_resolve_file(file.file_id, target_files) {
                continue;
            }
            for (view, method, line) in django_view_methods(file) {
                if insert_edge(ResolvedEdge {
                    src: view,
                    dst: method,
                    kind: EdgeKind::Calls,
                    callsite_line: line,
                    col: 0,
                    flags: (EdgeFlags::SYNTHESIZED | EdgeFlags::DYNAMIC)
                        .with_provenance(ProvenanceTier::Ambiguous)
                        .with_call_kind(CallKind::DynamicDispatch),
                    confidence: 40,
                    pass: 4,
                    meta: Some(EdgeMetaRecord {
                        metadata_json: serde_json::json!({ "synth_by": DJANGO_VIEW_DISPATCH })
                            .to_string(),
                        synth_by: Some(DJANGO_VIEW_DISPATCH.to_owned()),
                        registered_at: Some(file.file_id),
                    }),
                }) {
                    out.stats.pass4_contract_edges += 1;
                }
            }
        }
    }

    // Pass 4b: dynamic dispatch. An import or a receiver type says more than a synthesizer; a
    // name that merely matched (Passes 3 and 5) says less.
    for edge in link_all(&idx, &import_table, &supertypes, files, target_files, oversized_keys) {
        let key = (edge.src, edge.dst, edge.kind, edge.callsite_line);
        match edge_map.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(edge);
            }
            Entry::Occupied(mut slot) if matches!(slot.get().pass, 3 | 5) => {
                slot.insert(edge);
            }
            Entry::Occupied(_) => continue,
        }
        out.stats.synthesized_edges += 1;
    }

    // Propagate per-function validator summary flags (`VALIDATED_MUST` / `VALIDATED_MAY`) onto
    // non-structural edges when either caller or target carries the summary, keeping `OBSERVED`
    // strictly orthogonal.
    for edge in edge_map.values_mut() {
        if edge.kind == EdgeKind::Contains {
            continue;
        }
        let src_flags = idx.node_by_id.get(&edge.src).map_or(0, |s| s.flags);
        let dst_flags = idx.node_by_id.get(&edge.dst).map_or(0, |s| s.flags);
        let both = src_flags | dst_flags;
        if (both & NODE_FLAG_VALIDATED_MUST) != 0 {
            edge.flags = EdgeFlags::from_bits_truncate(
                (edge.flags.bits() & !EdgeFlags::VALIDATED_MAY.bits())
                    | EdgeFlags::VALIDATED_MUST.bits(),
            );
        } else if (both & NODE_FLAG_VALIDATED_MAY) != 0 {
            edge.flags |= EdgeFlags::VALIDATED_MAY;
        }
    }

    out.file_deps = record_workspace_read_deps(
        &idx,
        files,
        &import_table,
        &export_graph,
        &supertypes,
        &all_type_hints,
        &edge_map,
        &out.contracts,
        target_files,
    );

    out.contract_links = contract_links;
    out.edges = edge_map.into_values().collect();
    out.unresolved_refs.sort_by(|a, b| {
        (a.file_id, a.from_nid, a.line, a.reference_kind, &a.reference_name).cmp(&(
            b.file_id,
            b.from_nid,
            b.line,
            b.reference_kind,
            &b.reference_name,
        ))
    });

    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn record_workspace_read_deps(
    idx: &WorkspaceIndex<'_>,
    files: &[ResolvedFileInput],
    import_table: &HashMap<FileId, FileImportBindings>,
    export_graph: &ModuleExportGraph,
    supertypes: &HashMap<NodeId, Vec<NodeId>>,
    all_type_hints: &HashMap<FileId, FileTypeHints>,
    edge_map: &BTreeMap<(NodeId, NodeId, EdgeKind, u32), ResolvedEdge>,
    contracts: &[ContractRecord],
    target_files: Option<&HashSet<FileId>>,
) -> HashMap<FileId, Vec<i64>> {
    let rec = ReadDepRecorder::new(target_files);

    // Precompute `(file_id, callsite_line, dst_name)` for edges that resolved within the same file:
    // adding a same-named symbol in an unrelated file cannot beat same-file precedence.
    let mut same_file_resolved: HashMap<FileId, HashSet<(u32, &str)>> = HashMap::new();
    for edge in edge_map.values() {
        if let (Some(src), Some(dst)) = (idx.node_by_id.get(&edge.src), idx.node_by_id.get(&edge.dst))
            && src.file_id == dst.file_id
        {
            same_file_resolved
                .entry(src.file_id)
                .or_default()
                .insert((edge.callsite_line, dst.name.as_str()));
        }
    }

    // Precompute `fid -> outgoing reexport target fids` from `export_graph` once (O(E)).
    let mut reexport_targets_by_fid: HashMap<FileId, Vec<FileId>> = HashMap::new();
    for (&sfid, targets) in &export_graph.wildcard_reexports {
        reexport_targets_by_fid
            .entry(sfid)
            .or_default()
            .extend(targets.iter().copied());
    }
    for ((sfid, _), entries) in &export_graph.named_reexports {
        reexport_targets_by_fid
            .entry(*sfid)
            .or_default()
            .extend(entries.iter().map(|(tfid, _)| *tfid));
    }
    for ((sfid, _), targets) in &export_graph.namespace_reexports {
        reexport_targets_by_fid
            .entry(*sfid)
            .or_default()
            .extend(targets.iter().copied());
    }

    // Helper: walk all transitive supertypes of `start_nid` and record `TypeHierarchy` on `fid`.
    let record_supertypes_chain = |fid: FileId, family: LangFamily, start_nid: NodeId| {
        let mut q = VecDeque::new();
        let mut seen = HashSet::new();
        if let Some(sym) = idx.node_by_id.get(&start_nid) {
            rec.record(
                fid,
                ReadDep::TypeHierarchy {
                    family,
                    type_name: &sym.name,
                },
            );
        }
        seen.insert(start_nid);
        q.push_back((start_nid, 0usize));
        while let Some((cur, depth)) = q.pop_front() {
            if depth >= 8 {
                continue;
            }
            if let Some(parents) = supertypes.get(&cur) {
                for &p in parents {
                    if seen.insert(p) {
                        if let Some(psym) = idx.node_by_id.get(&p) {
                            rec.record(
                                fid,
                                ReadDep::TypeHierarchy {
                                    family,
                                    type_name: &psym.name,
                                },
                            );
                        }
                        q.push_back((p, depth + 1));
                    }
                }
            }
        }
    };

    for file in files {
        let fid = file.file_id;
        if !rec.tracks(fid) {
            continue;
        }
        let family = LangFamily::from_lang_code(file.lang_code);
        let pkg_root = package_root_for(idx, file.pkg_id);

        // 1. ModuleSpec & PackageDir probes (every import, binding, reexport, and import ref — hits & misses).
        let own_dir = parent_posix_dir(&file.rel_path);
        if family == LangFamily::Go {
            rec.record(
                fid,
                ReadDep::PackageDir {
                    family,
                    dir_path: own_dir,
                },
            );
        }
        for imp in &file.file_facts.imports {
            rec.record_module_spec(fid, family, &file.rel_path, &imp.module_path, pkg_root);
            if family == LangFamily::Go {
                let clean = imp.module_path.trim_matches('/');
                if !clean.is_empty() {
                    rec.record(
                        fid,
                        ReadDep::PackageDir {
                            family,
                            dir_path: clean,
                        },
                    );
                    let parts: Vec<&str> = clean.split('/').collect();
                    for i in 1..parts.len() {
                        let suffix = parts[i..].join("/");
                        rec.record(
                            fid,
                            ReadDep::PackageDir {
                                family,
                                dir_path: &suffix,
                            },
                        );
                    }
                }
            } else if family == LangFamily::Jvm
                && (imp.module_path.ends_with(".*") || imp.imported_names.iter().any(|n| n == "*"))
            {
                let dir = imp.module_path.trim_end_matches(".*").replace('.', "/");
                if !dir.is_empty() {
                    rec.record(
                        fid,
                        ReadDep::PackageDir {
                            family,
                            dir_path: &dir,
                        },
                    );
                }
            }
        }
        for b in &file.file_facts.import_bindings {
            rec.record_module_spec(fid, family, &file.rel_path, &b.module, pkg_root);
            if family == LangFamily::Python
                && let Some(exp) = b.exported.as_deref().filter(|s| *s != "*")
            {
                rec.record_module_spec(
                    fid,
                    family,
                    &file.rel_path,
                    &format!("{}.{exp}", b.module),
                    pkg_root,
                );
            }
        }
        for rx in &file.file_facts.reexports {
            if let Some(m) = rx.module.as_deref() {
                rec.record_module_spec(fid, family, &file.rel_path, m, pkg_root);
            }
        }
        for eref in &file.refs {
            if matches!(eref.edge_kind, EdgeKind::Imports | EdgeKind::Exports) {
                rec.record_module_spec(fid, family, &file.rel_path, &eref.target_name, pkg_root);
            }
        }

        // 2. ExportSurface dependencies (namespace, wildcard, default, re-export, and barrel
        //    importers + their transitive barrels). Pure explicit named imports (`import { a }`)
        //    rely on `SymbolLookup` + reverse edges so adding an unrelated export does not wake them.
        if let Some(bindings) = import_table.get(&fid) {
            let mut visited_exp = HashSet::new();
            let mut eq = VecDeque::new();
            let has_broad_import = !file.file_facts.reexports.is_empty()
                || is_barrel_file(&file.rel_path)
                || file.refs.iter().any(|r| r.edge_kind == EdgeKind::Exports)
                || file
                    .file_facts
                    .import_bindings
                    .iter()
                    .any(|b| b.exported.is_none() || b.exported.as_deref() == Some("*"))
                || file
                    .file_facts
                    .imports
                    .iter()
                    .any(|i| i.imported_names.iter().any(|n| n == "*"));
            if has_broad_import {
                for &tfid in &bindings.imported_files {
                    if tfid != fid && visited_exp.insert(tfid) {
                        eq.push_back((tfid, 0usize));
                    }
                }
            }
            if family == LangFamily::Python {
                for &tfid in &bindings.imported_files {
                    if let Some(tpath) = idx.path_by_file.get(&tfid) {
                        for init in package_inits(tpath) {
                            rec.record(fid, ReadDep::AncestorConfig { rel_path: &init });
                            if let Some(&init_fid) = idx.file_by_path.get(&init)
                                && init_fid != fid
                                && visited_exp.insert(init_fid)
                            {
                                eq.push_back((init_fid, 0usize));
                            }
                        }
                    }
                }
            }
            for fids in bindings.namespace_bindings.values() {
                for &tfid in fids {
                    if tfid != fid && visited_exp.insert(tfid) {
                        eq.push_back((tfid, 0usize));
                    }
                }
            }
            for (_, _, fids) in &bindings.scoped_namespace_bindings {
                for &tfid in fids {
                    if tfid != fid && visited_exp.insert(tfid) {
                        eq.push_back((tfid, 0usize));
                    }
                }
            }
            // Also record ExportSurface for any imported target file that is itself a barrel/re-exporter
            // so transitive barrel edits always wake explicit named importers too.
            for &tfid in &bindings.imported_files {
                if tfid != fid && reexport_targets_by_fid.contains_key(&tfid) && visited_exp.insert(tfid) {
                    eq.push_back((tfid, 0usize));
                }
            }
            // Explicit named imports record `SymbolLookup` for every imported name (even if unused yet).
            for b in &file.file_facts.import_bindings {
                if let Some(exp) = b.exported.as_deref().filter(|s| *s != "*") {
                    rec.record(
                        fid,
                        ReadDep::SymbolLookup {
                            family,
                            symbol_name: exp,
                        },
                    );
                }
            }
            for imp in &file.file_facts.imports {
                for n in &imp.imported_names {
                    if n != "*" {
                        rec.record(
                            fid,
                            ReadDep::SymbolLookup {
                                family,
                                symbol_name: n,
                            },
                        );
                    }
                }
            }
            while let Some((tfid, depth)) = eq.pop_front() {
                rec.record(fid, ReadDep::ExportSurface { target_file_id: tfid });
                if depth >= 8 {
                    continue;
                }
                if let Some(nexts) = reexport_targets_by_fid.get(&tfid) {
                    for &nfid in nexts {
                        if nfid != fid && visited_exp.insert(nfid) {
                            eq.push_back((nfid, depth + 1));
                        }
                    }
                }
            }
        }

        // 3. Python `conftest.py` ancestor config probes + fixture parameter lookups.
        if file.language == "python" {
            rec.record_ancestor_conftest(fid, &file.rel_path);
            for attr in &file.file_facts.attrs {
                if attr.name.ends_with("usefixtures") {
                    for a in &attr.args {
                        rec.record(
                            fid,
                            ReadDep::SymbolLookup {
                                family: LangFamily::Python,
                                symbol_name: a,
                            },
                        );
                    }
                }
            }
            for sym in &file.nodes {
                if (sym.kind == NodeKind::Function || sym.kind == NodeKind::Method)
                    && let Some(sig) = sym.signature.as_deref()
                    && let Some(open) = sig.find('(')
                    && let Some(close) = sig[open + 1..].find(')')
                {
                    for raw_p in sig[open + 1..open + 1 + close].split(',') {
                        let pname = raw_p
                            .split([':', '='])
                            .next()
                            .unwrap_or("")
                            .trim()
                            .trim_start_matches('*');
                        if !pname.is_empty() && pname != "self" && pname != "cls" {
                            rec.record(
                                fid,
                                ReadDep::SymbolLookup {
                                    family: LangFamily::Python,
                                    symbol_name: pname,
                                },
                            );
                        }
                    }
                }
            }
        }

        // 4. TypeHierarchy (own types + Extends/Implements bases + receiver types + transitive supertypes)
        //    and SymbolLookup probes.
        let mut probed_types: HashSet<&str> = HashSet::new();
        for sym in &file.nodes {
            if is_type_node_kind(sym.kind) || sym.kind == NodeKind::TypeAlias {
                record_supertypes_chain(fid, family, sym.nid);
            }
            if let Some(owner) = owner_name_from_qname(&sym.qualified_name, &sym.name) {
                probed_types.insert(owner);
            }
        }
        let mut typed_receivers: HashSet<&str> = HashSet::new();
        if let Some(hints) = all_type_hints.get(&fid) {
            for ((_, var), ty) in &hints.scoped {
                typed_receivers.insert(var.as_str());
                let clean = ty
                    .split(['<', '|', '&', '[', ' '])
                    .next()
                    .unwrap_or(ty)
                    .trim();
                if !clean.is_empty() {
                    probed_types.insert(clean);
                }
            }
            for (var, ty) in hints.file_wide.iter().chain(hints.fields.iter()) {
                typed_receivers.insert(var.as_str());
                let clean = ty
                    .split(['<', '|', '&', '[', ' '])
                    .next()
                    .unwrap_or(ty)
                    .trim();
                if !clean.is_empty() {
                    probed_types.insert(clean);
                }
            }
        }
        let own_type_names: HashSet<&str> = file
            .nodes
            .iter()
            .filter(|s| is_type_node_kind(s.kind) || s.kind == NodeKind::TypeAlias)
            .map(|s| s.name.as_str())
            .collect();
        let same_file_hits = same_file_resolved.get(&fid);
        for eref in &file.refs {
            if is_hard_negative_ref(eref, &file.language) {
                continue;
            }
            if matches!(eref.edge_kind, EdgeKind::Imports | EdgeKind::Exports) {
                continue;
            }
            let tname = eref.target_name.trim();
            if !tname.is_empty() {
                let resolved_in_own_file =
                    same_file_hits.is_some_and(|s| s.contains(&(eref.line, tname)));
                let record_sym = !resolved_in_own_file
                    && match eref.receiver.as_deref() {
                        None => true,
                        Some(recv) => {
                            let head = recv.split(['.', ':']).next().unwrap_or(recv).trim();
                            let tail = recv
                                .strip_suffix("()")
                                .unwrap_or(recv)
                                .rsplit(['.', ':'])
                                .next()
                                .unwrap_or(head)
                                .trim();
                            let receiver_is_typed = is_own_type_receiver(head)
                                || typed_receivers.contains(head)
                                || typed_receivers.contains(tail)
                                || own_type_names.contains(head);
                            !receiver_is_typed && !is_common_method_name(tname)
                        }
                    };
                if record_sym {
                    rec.record(
                        fid,
                        ReadDep::SymbolLookup {
                            family,
                            symbol_name: tname,
                        },
                    );
                }
                if matches!(
                    eref.edge_kind,
                    EdgeKind::Extends
                        | EdgeKind::Implements
                        | EdgeKind::Instantiates
                        | EdgeKind::TypeOf
                ) {
                    let base = tname.rsplit(['.', ':']).next().unwrap_or(tname);
                    probed_types.insert(base);
                }
            }
            if let Some(recv) = eref.receiver.as_deref() {
                if let Some(ctor_ty) = extract_inline_ctor_type_name(recv) {
                    probed_types.insert(ctor_ty);
                    if let Some(ctail) = ctor_ty.rsplit(['.', ':']).next()
                        && !ctail.is_empty()
                    {
                        probed_types.insert(ctail);
                    }
                }
                let head = recv.split(['.', ':']).next().unwrap_or(recv).trim();
                let tail = recv.rsplit(['.', ':']).next().unwrap_or(recv).trim();
                if !head.is_empty() && !is_own_type_receiver(head) {
                    rec.record(
                        fid,
                        ReadDep::SymbolLookup {
                            family,
                            symbol_name: head,
                        },
                    );
                    probed_types.insert(head);
                }
                if !tail.is_empty() && tail != head && !is_own_type_receiver(tail) {
                    probed_types.insert(tail);
                }
            }
        }
        for read in &file.file_facts.value_reads {
            rec.record(
                fid,
                ReadDep::SymbolLookup {
                    family,
                    symbol_name: &read.name,
                },
            );
            if let Some(recv) = read.receiver.as_deref() {
                let clean = recv.strip_prefix("__type:").unwrap_or(recv);
                let head = clean.split(['.', ':']).next().unwrap_or(clean).trim();
                if !head.is_empty() && !is_own_type_receiver(head) {
                    rec.record(
                        fid,
                        ReadDep::SymbolLookup {
                            family,
                            symbol_name: head,
                        },
                    );
                    probed_types.insert(head);
                }
            }
        }
        for ty in probed_types {
            rec.record(
                fid,
                ReadDep::TypeHierarchy {
                    family,
                    type_name: ty,
                },
            );
            if let Some(nids) = idx.global_by_name.get(ty) {
                for &tnid in nids {
                    if let Some(tsym) = idx.node_by_id.get(&tnid)
                        && shares_types(file.lang_code, tsym.lang_code)
                        && (is_type_node_kind(tsym.kind) || tsym.kind == NodeKind::TypeAlias)
                    {
                        record_supertypes_chain(fid, family, tnid);
                    }
                }
            }
        }

        // 5. ContractEndpoint & LangFamily-scoped ContractHandlerSymbol probes.
        for r in &file.file_facts.routes {
            let ck = canonical_contract_dep_key(&pano_contracts::http_contract_key(&r.method, &r.path));
            rec.record(fid, ReadDep::ContractEndpoint { canonical_key: &ck });
            if let Some(router_var) = r.owner.as_deref() {
                let mk = format!("mount:{router_var}");
                rec.record(fid, ReadDep::ContractEndpoint { canonical_key: &mk });
            }
            if let Some(h) = r.handler.as_deref() {
                let htail = h.rsplit(['.', ':']).next().unwrap_or(h).trim();
                if !htail.is_empty() {
                    rec.record(
                        fid,
                        ReadDep::ContractHandlerSymbol {
                            family,
                            symbol_name: htail,
                        },
                    );
                }
            }
        }
        for c in &file.file_facts.client_calls {
            let ck = canonical_contract_dep_key(&pano_contracts::http_contract_key(&c.method, &c.url));
            rec.record(fid, ReadDep::ContractEndpoint { canonical_key: &ck });
            if let Some(sym) = c.prefix_symbol.as_deref() {
                rec.record(
                    fid,
                    ReadDep::SymbolLookup {
                        family,
                        symbol_name: sym,
                    },
                );
            }
            if let Some(recv) = c.receiver.as_deref() {
                let mk = format!("mount:{recv}");
                rec.record(fid, ReadDep::ContractEndpoint { canonical_key: &mk });
                rec.record(
                    fid,
                    ReadDep::SymbolLookup {
                        family,
                        symbol_name: recv,
                    },
                );
            }
        }
        for m in &file.file_facts.mounts {
            let mk = format!("mount:{}", m.target);
            rec.record(fid, ReadDep::ContractEndpoint { canonical_key: &mk });
            if let Some(owner_var) = m.owner.as_deref() {
                let omk = format!("mount:{owner_var}");
                rec.record(fid, ReadDep::ContractEndpoint { canonical_key: &omk });
            }
            if m.target_is_module {
                rec.record_module_spec(fid, family, &file.rel_path, &m.target, pkg_root);
            }
            if let Some(sym) = m.prefix_symbol.as_deref() {
                rec.record(
                    fid,
                    ReadDep::SymbolLookup {
                        family,
                        symbol_name: sym,
                    },
                );
            }
        }
        for t in &file.file_facts.topic_events {
            let ck = canonical_contract_dep_key(&t.key);
            rec.record(fid, ReadDep::ContractEndpoint { canonical_key: &ck });
        }
    }

    // Record emitted Pass 4 contracts per file (covers topics, tables, env, DI, route handlers).
    for c in contracts {
        let fid = c.file_id;
        if !rec.tracks(fid) {
            continue;
        }
        let ck = canonical_contract_dep_key(&c.key);
        rec.record(fid, ReadDep::ContractEndpoint { canonical_key: &ck });
        if let Some(meta_raw) = c.meta_json.as_deref()
            && let Ok(v) = serde_json::from_str::<serde_json::Value>(meta_raw)
            && let Some(sym) = v.get("symbol_name").and_then(|s| s.as_str())
        {
            let tail = sym.rsplit(['.', ':']).next().unwrap_or(sym).trim();
            if !tail.is_empty()
                && let Some(file) = files.iter().find(|f| f.file_id == fid)
            {
                rec.record(
                    fid,
                    ReadDep::ContractHandlerSymbol {
                        family: LangFamily::from_lang_code(file.lang_code),
                        symbol_name: tail,
                    },
                );
            }
        }
    }

    rec.into_sorted_map()
}

// ============================================================================
// Workspace Symbol Index & Roaring Bitmaps
// ============================================================================

pub(crate) struct WorkspaceIndex<'a> {
    repo_root: &'a Path,
    packages: &'a [DiscoveredPackage],
    ts_aliases: WorkspaceTsAliases,
    pkg_by_name: HashMap<String, PackageId>,
    file_by_path: HashMap<String, FileId>,
    file_by_stem: HashMap<String, FileId>,
    pub(crate) path_by_file: HashMap<FileId, &'a str>,
    files_by_dir: HashMap<String, Vec<FileId>>,
    test_files: HashSet<FileId>,
    pub(crate) file_node_by_file: HashMap<FileId, NodeId>,
    pkg_by_file: HashMap<FileId, PackageId>,
    pub(crate) node_by_id: HashMap<NodeId, &'a AllocatedSymbol>,
    nodes_by_file: HashMap<FileId, Vec<NodeId>>,
    pub(crate) by_file_and_name: HashMap<(FileId, String), Vec<NodeId>>,
    exported_by_file_and_name: HashMap<(FileId, String), Vec<NodeId>>,
    by_pkg_and_name: HashMap<(PackageId, String), Vec<NodeId>>,
    global_by_name: HashMap<String, Vec<NodeId>>,
    global_by_qname: HashMap<String, Vec<NodeId>>,
    members_by_owner: HashMap<NodeId, HashMap<String, Vec<NodeId>>>,
    members_by_owner_name: HashMap<String, HashMap<String, Vec<NodeId>>>,
    /// Variables and constants declared outside every function and type.
    module_variables: HashSet<NodeId>,
    /// Innermost function that holds the definition of a symbol, for symbols inside functions.
    holder_fn: HashMap<NodeId, NodeId>,
    links: PackageLinks,
    /// Packages whose build tool imports components and composables by name (Nuxt).
    auto_import_pkgs: HashSet<PackageId>,
}

impl<'a> WorkspaceIndex<'a> {
    /// `cand` is defined in the body of a function that `from` is not part of.
    fn is_foreign_local(&self, cand: NodeId, from: NodeId) -> bool {
        let Some(&holder) = self.holder_fn.get(&cand) else {
            return false;
        };
        let mut cur = Some(from);
        while let Some(nid) = cur {
            if nid == holder {
                return false;
            }
            cur = self.holder_fn.get(&nid).copied();
        }
        true
    }

    /// Can `file` use `cand` at all, going by the manifests? An import that resolved is proof.
    fn can_link(
        &self,
        file: &ResolvedFileInput,
        bindings: Option<&FileImportBindings>,
        cand: &AllocatedSymbol,
        caller_is_test: bool,
    ) -> bool {
        // Cargo builds these with the development dependencies.
        let is_dev_code = || {
            file.language == "rust"
                && file.rel_path.split('/').any(|d| matches!(d, "examples" | "benches" | "tests"))
        };
        self.links.can_link(file.pkg_id, cand.pkg_id, file.lang_code, caller_is_test || is_dev_code())
            || bindings.is_some_and(|b| b.imported_files.binary_search(&cand.file_id).is_ok())
    }
    fn build(
        repo_root: &'a Path,
        packages: &'a [DiscoveredPackage],
        files: &'a [ResolvedFileInput],
    ) -> Self {
        let ts_aliases = WorkspaceTsAliases::load(
            repo_root,
            packages,
            files.iter().map(|f| f.rel_path.as_str()),
        );
        let mut pkg_by_name = HashMap::new();
        for pkg in packages {
            pkg_by_name.insert(pkg.name.clone(), pkg.id);
            pkg_by_name.insert(pkg.name.replace('-', "_"), pkg.id);
        }

        let mut file_by_path = HashMap::with_capacity(files.len());
        let mut stem_best: HashMap<String, (u8, &'a str, FileId)> =
            HashMap::with_capacity(files.len() * 2);
        let mut path_by_file: HashMap<FileId, &'a str> = HashMap::with_capacity(files.len());
        let mut files_by_dir: HashMap<String, Vec<FileId>> = HashMap::new();
        let mut test_files: HashSet<FileId> = HashSet::new();
        let mut file_node_by_file = HashMap::with_capacity(files.len());
        let mut pkg_by_file = HashMap::with_capacity(files.len());
        let total_nodes: usize = files.iter().map(|f| f.nodes.len()).sum();
        let mut node_by_id = HashMap::with_capacity(total_nodes);
        let mut nodes_by_file: HashMap<FileId, Vec<NodeId>> = HashMap::with_capacity(files.len());
        let mut by_file_and_name: HashMap<(FileId, String), Vec<NodeId>> =
            HashMap::with_capacity(total_nodes);
        let mut exported_by_file_and_name: HashMap<(FileId, String), Vec<NodeId>> = HashMap::new();
        let mut by_pkg_and_name: HashMap<(PackageId, String), Vec<NodeId>> = HashMap::new();
        let mut global_by_name: HashMap<String, Vec<NodeId>> = HashMap::new();
        let mut global_by_qname: HashMap<String, Vec<NodeId>> = HashMap::new();
        let mut members_by_owner: HashMap<NodeId, HashMap<String, Vec<NodeId>>> = HashMap::new();
        let mut members_by_owner_name: HashMap<String, HashMap<String, Vec<NodeId>>> =
            HashMap::new();

        for file in files {
            file_by_path.insert(file.rel_path.clone(), file.file_id);
            path_by_file.insert(file.file_id, file.rel_path.as_str());
            register_file_stems(&file.rel_path, file.file_id, &mut stem_best);
            if file.is_test_file {
                test_files.insert(file.file_id);
            }
            let parent_dir = parent_posix_dir(&file.rel_path).to_owned();
            files_by_dir
                .entry(parent_dir)
                .or_default()
                .push(file.file_id);
            pkg_by_file.insert(file.file_id, file.pkg_id);

            for sym in &file.nodes {
                node_by_id.insert(sym.nid, sym);
                nodes_by_file.entry(file.file_id).or_default().push(sym.nid);

                if sym.kind == NodeKind::File {
                    file_node_by_file.entry(file.file_id).or_insert(sym.nid);
                }

                if sym.kind != NodeKind::File {
                    by_file_and_name
                        .entry((file.file_id, sym.name.clone()))
                        .or_default()
                        .push(sym.nid);
                    if sym.is_exported {
                        exported_by_file_and_name
                            .entry((file.file_id, sym.name.clone()))
                            .or_default()
                            .push(sym.nid);
                    }
                    by_pkg_and_name
                        .entry((file.pkg_id, sym.name.clone()))
                        .or_default()
                        .push(sym.nid);
                    global_by_name
                        .entry(sym.name.clone())
                        .or_default()
                        .push(sym.nid);
                }

                if !sym.qualified_name.is_empty() {
                    global_by_qname
                        .entry(sym.qualified_name.clone())
                        .or_default()
                        .push(sym.nid);
                }

                // Owner-to-member containment map
                let is_type_member_var = sym.kind == NodeKind::Variable
                    && sym
                        .parent_key
                        .as_deref()
                        .and_then(|pk| file.local_key_map.get(pk))
                        .and_then(|n| node_by_id.get(n))
                        .is_some_and(|parent| is_type_node_kind(parent.kind));
                if is_type_member_var
                    || matches!(
                        sym.kind,
                        NodeKind::Method
                            | NodeKind::Field
                            | NodeKind::Property
                            | NodeKind::Constant
                            | NodeKind::EnumMember
                            | NodeKind::Function
                    )
                {
                    if let Some(pk) = sym.parent_key.as_deref()
                        && let Some(&parent_nid) = file.local_key_map.get(pk)
                    {
                        members_by_owner
                            .entry(parent_nid)
                            .or_default()
                            .entry(sym.name.clone())
                            .or_default()
                            .push(sym.nid);
                    }
                    // Also index by qualified_name prefix (`Foo::bar` or `Foo.bar`) so Rust `impl`
                    // methods or Go receiver methods attach to their struct/class name cleanly.
                    if let Some(owner_name) = owner_name_from_qname(&sym.qualified_name, &sym.name)
                    {
                        members_by_owner_name
                            .entry(owner_name.to_owned())
                            .or_default()
                            .entry(sym.name.clone())
                            .or_default()
                            .push(sym.nid);
                    }
                }
            }
        }

        let mut holder_fn: HashMap<NodeId, NodeId> = HashMap::new();
        let mut module_variables: HashSet<NodeId> = HashSet::new();
        for file in files {
            for sym in &file.nodes {
                if matches!(sym.kind, NodeKind::Variable | NodeKind::Constant) {
                    let owner = sym
                        .parent_key
                        .as_deref()
                        .and_then(|pk| file.local_key_map.get(pk))
                        .and_then(|n| node_by_id.get(n))
                        .map(|s| s.kind);
                    let is_nested = match owner {
                        Some(k) => {
                            is_type_node_kind(k) || matches!(k, NodeKind::Function | NodeKind::Method)
                        }
                        // A snapshot slice can lack the owner.
                        None => owner_name_from_qname(&sym.qualified_name, &sym.name).is_some(),
                    };
                    if !is_nested {
                        module_variables.insert(sym.nid);
                    }
                }
                let mut parent = sym.parent_key.as_deref();
                for _ in 0..8 {
                    let Some(owner) = parent
                        .and_then(|pk| file.local_key_map.get(pk))
                        .and_then(|n| node_by_id.get(n).copied())
                    else {
                        break;
                    };
                    if owner.nid != sym.nid
                        && matches!(owner.kind, NodeKind::Function | NodeKind::Method)
                    {
                        holder_fn.insert(sym.nid, owner.nid);
                        break;
                    }
                    parent = owner.parent_key.as_deref();
                }
            }
        }

        // Link `members_by_owner_name` into `members_by_owner` for matching types in the same package.
        // Several files of one package can each declare a private type with the same name
        // (`struct Walker` per language walker), so a member that sits next to its own declaration
        // of that type never attaches to a namesake in another file. A member without one
        // attaches to the nearest namesake.
        let types_named = |pkg: PackageId, name: &str| -> Vec<&AllocatedSymbol> {
            by_pkg_and_name
                .get(&(pkg, name.to_owned()))
                .into_iter()
                .flatten()
                .filter_map(|n| node_by_id.get(n).copied())
                .filter(|s| is_type_node_kind(s.kind))
                .collect()
        };
        for file in files {
            for sym in &file.nodes {
                if is_type_node_kind(sym.kind)
                    && let Some(by_member) = members_by_owner_name.get(&sym.name)
                {
                    let namesakes = types_named(sym.pkg_id, &sym.name);
                    let mut owns: HashMap<FileId, bool> = HashMap::new();
                    let mut is_owner_of = |member_file: FileId| {
                        *owns.entry(member_file).or_insert_with(|| {
                            nearest_types(&namesakes, member_file, &path_by_file)
                                .contains(&sym.nid)
                        })
                    };
                    let entry = members_by_owner.entry(sym.nid).or_default();
                    for (mname, nids) in by_member {
                        for &mnid in nids {
                            if let Some(msym) = node_by_id.get(&mnid)
                                && msym.pkg_id == sym.pkg_id
                                && is_owner_of(msym.file_id)
                            {
                                let list = entry.entry(mname.clone()).or_default();
                                if !list.contains(&mnid) {
                                    list.push(mnid);
                                }
                            }
                        }
                        // The first one wins a lookup: the one next to the type, whatever order
                        // the files came in.
                        if let Some(list) = entry.get_mut(mname) {
                            list.sort_by_key(|n| {
                                let m = node_by_id.get(n);
                                let file = m.map(|m| m.file_id);
                                (
                                    file != Some(sym.file_id),
                                    file.and_then(|f| path_by_file.get(&f).copied()),
                                    m.map(|m| m.start_line),
                                )
                            });
                        }
                    }
                }
            }
        }

        let file_by_stem: HashMap<String, FileId> = stem_best
            .into_iter()
            .map(|(k, (_, _, fid))| (k, fid))
            .collect();

        Self {
            repo_root,
            packages,
            ts_aliases,
            pkg_by_name,
            file_by_path,
            file_by_stem,
            path_by_file,
            files_by_dir,
            test_files,
            file_node_by_file,
            pkg_by_file,
            node_by_id,
            nodes_by_file,
            by_file_and_name,
            exported_by_file_and_name,
            by_pkg_and_name,
            global_by_name,
            global_by_qname,
            members_by_owner,
            members_by_owner_name,
            module_variables,
            holder_fn,
            links: PackageLinks::load(repo_root, packages),
            auto_import_pkgs: packages
                .iter()
                .filter(|p| {
                    ["nuxt.config.ts", "nuxt.config.js", "nuxt.config.mjs"]
                        .iter()
                        .any(|f| repo_root.join(&p.root_path).join(f).exists())
                })
                .map(|p| p.id)
                .collect(),
        }
    }
}

/// Which of several types with one name the members in `member_file` belong to: the ones declared
/// in that file, else the ones whose module or directory is nearest.
fn nearest_types(
    namesakes: &[&AllocatedSymbol],
    member_file: FileId,
    path_by_file: &HashMap<FileId, &str>,
) -> Vec<NodeId> {
    let here: Vec<NodeId> =
        namesakes.iter().filter(|s| s.file_id == member_file).map(|s| s.nid).collect();
    if !here.is_empty() || namesakes.len() < 2 {
        return if here.is_empty() { namesakes.iter().map(|s| s.nid).collect() } else { here };
    }
    let module_dir = |f: FileId| {
        path_by_file.get(&f).map_or("", |p| {
            if p.ends_with(".rs") { rust_module_dir(p) } else { parent_posix_dir(p) }
        })
    };
    let from = module_dir(member_file);
    let depth = |s: &AllocatedSymbol| {
        module_dir(s.file_id).split('/').zip(from.split('/')).take_while(|(a, b)| a == b).count()
    };
    let nearest = namesakes.iter().map(|s| depth(s)).max();
    namesakes.iter().filter(|s| Some(depth(s)) == nearest).map(|s| s.nid).collect()
}

fn insert_ranked_stem<'a>(
    stem_best: &mut HashMap<String, (u8, &'a str, FileId)>,
    stem: &str,
    rank: u8,
    rel_path: &'a str,
    fid: FileId,
) {
    match stem_best.get_mut(stem) {
        Some(entry) => {
            if (rank, rel_path) < (entry.0, entry.1) {
                *entry = (rank, rel_path, fid);
            }
        }
        None => {
            stem_best.insert(stem.to_owned(), (rank, rel_path, fid));
        }
    }
}

pub(crate) fn register_file_stems<'a>(
    rel_path: &'a str,
    fid: FileId,
    stem_best: &mut HashMap<String, (u8, &'a str, FileId)>,
) {
    const EXTS: &[&str] = &[
        ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".svelte", ".vue", ".astro",
        ".rs", ".py", ".go", ".java", ".cs", ".kt", ".rb", ".php", ".swift", ".h", ".hpp", ".c",
        ".cpp", ".tla", ".spock", ".lean", ".sh", ".bash", ".zsh",
    ];
    for (idx, ext) in EXTS.iter().enumerate() {
        if let Some(stem) = rel_path.strip_suffix(ext) {
            insert_ranked_stem(stem_best, stem, idx as u8, rel_path, fid);
            break;
        }
    }
    const INDEXES: &[&str] = &[
        "/index.ts",
        "/index.tsx",
        "/index.mts",
        "/index.cts",
        "/index.js",
        "/index.jsx",
        "/index.mjs",
        "/index.cjs",
        "/mod.rs",
        "/lib.rs",
        "/__init__.py",
    ];
    for (idx, suffix) in INDEXES.iter().enumerate() {
        if let Some(dir) = rel_path.strip_suffix(suffix) {
            insert_ranked_stem(stem_best, dir, 30 + idx as u8, rel_path, fid);
            break;
        }
    }
}

// ============================================================================
// Pass 1: Import Resolution & Re-Export Chasing
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ScopeWindow {
    pub(crate) lines: (u32, u32),
    pub(crate) span: Option<(u32, u16, u32, u16)>,
}

impl ScopeWindow {
    fn from_binding(b: &ImportBinding) -> Option<Self> {
        match (b.scope_lines, b.scope_span) {
            (Some(lines), span) => Some(Self { lines, span }),
            (None, Some(span)) => Some(Self {
                lines: (span.0, span.2),
                span: Some(span),
            }),
            (None, None) => None,
        }
    }

    pub(crate) fn contains(&self, line: u32, col: Option<u16>) -> bool {
        if let (Some((sl, sc, el, ec)), Some(c)) = (self.span, col) {
            (sl, sc) <= (line, c) && (line, c) <= (el, ec)
        } else {
            self.lines.0 <= line && line <= self.lines.1
        }
    }

    fn tightness_key(&self) -> (u32, u16, std::cmp::Reverse<u32>, std::cmp::Reverse<u16>) {
        if let Some((sl, sc, el, ec)) = self.span {
            (el, ec, std::cmp::Reverse(sl), std::cmp::Reverse(sc))
        } else {
            (
                self.lines.1,
                u16::MAX,
                std::cmp::Reverse(self.lines.0),
                std::cmp::Reverse(0),
            )
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct FileImportBindings {
    /// Local symbol name -> exact resolved `NodeId`s (from named imports & re-exports).
    pub(crate) named_bindings: HashMap<String, Vec<NodeId>>,
    /// Local namespace/module alias -> target `FileId`s.
    pub(crate) namespace_bindings: HashMap<String, Vec<FileId>>,
    /// Scoped named bindings `(window, local_name, nids)` for block/callback-local imports.
    pub(crate) scoped_named_bindings: Vec<(ScopeWindow, String, Vec<NodeId>)>,
    /// Scoped namespace bindings `(window, local_name, fids)` for block/callback-local imports.
    pub(crate) scoped_namespace_bindings: Vec<(ScopeWindow, String, Vec<FileId>)>,
    /// Ordered list of imported `FileId`s.
    imported_files: Vec<FileId>,
    /// File-level `Imports` edges `(target_file_id, line)`.
    file_import_edges: Vec<(FileId, u32)>,
    /// Symbol-level `Imports` edges `(target_nid, line)`.
    symbol_import_edges: Vec<(NodeId, u32)>,
    /// Symbol-level `Exports` edges `(target_nid, line)` for barrel / local re-exports.
    symbol_export_edges: Vec<(NodeId, u32)>,
    /// Local names that come from outside the repository (`strings`, `os`, `Path`).
    external: HashSet<String>,
    /// Local names explicitly imported from a resolved in-repo module that does not export them.
    missing_named: HashSet<String>,
    /// Scoped missing named imports `(window, local_name)`.
    scoped_missing_named: Vec<(ScopeWindow, String)>,
}

impl FileImportBindings {
    /// `recv` starts with a name that the file imports from outside the repository.
    fn is_external(&self, recv: &str) -> bool {
        recv.split(['.', ':']).next().is_some_and(|head| self.external.contains(head))
    }

    /// True when `name` at `(line, col)` is bound to an explicit named import from a resolved
    /// in-repo module that does not export that name (and has no overriding resolved binding).
    fn is_missing_named_at_pos(&self, name: &str, line: u32, col: Option<u16>) -> bool {
        if self.lookup_named_at_pos(name, line, col).is_some() {
            return false;
        }
        self.missing_named.contains(name)
            || self
                .scoped_missing_named
                .iter()
                .any(|(win, local)| win.contains(line, col) && local == name)
    }

    /// Look up namespace target files for `name` at `(line, col)`, preferring the tightest
    /// enclosing scoped binding over file-wide `namespace_bindings`.
    fn lookup_namespace_at_pos(&self, name: &str, line: u32, col: Option<u16>) -> Option<&[FileId]> {
        type ScopeScore = (u32, u16, std::cmp::Reverse<u32>, std::cmp::Reverse<u16>);
        let mut best: Option<(ScopeScore, &[FileId])> = None;
        for (win, local, fids) in &self.scoped_namespace_bindings {
            if win.contains(line, col) && local == name {
                let key = win.tightness_key();
                if best.is_none_or(|(bkey, _)| key < bkey) {
                    best = Some((key, fids.as_slice()));
                }
            }
        }
        if let Some((_, fids)) = best {
            return Some(fids);
        }
        self.namespace_bindings.get(name).map(Vec::as_slice)
    }

    /// Look up named import `NodeId`s for `name` at `(line, col)`, preferring the tightest
    /// enclosing scoped binding over file-wide `named_bindings`.
    fn lookup_named_at_pos(&self, name: &str, line: u32, col: Option<u16>) -> Option<&[NodeId]> {
        type ScopeScore = (u32, u16, std::cmp::Reverse<u32>, std::cmp::Reverse<u16>);
        let mut best: Option<(ScopeScore, &[NodeId])> = None;
        for (win, local, nids) in &self.scoped_named_bindings {
            if win.contains(line, col) && local == name {
                let key = win.tightness_key();
                if best.is_none_or(|(bkey, _)| key < bkey) {
                    best = Some((key, nids.as_slice()));
                }
            }
        }
        if let Some((_, nids)) = best {
            return Some(nids);
        }
        self.named_bindings.get(name).map(Vec::as_slice)
    }

    fn lookup_named_at(&self, name: &str, line: u32) -> Option<&[NodeId]> {
        self.lookup_named_at_pos(name, line, None)
    }
}

/// Local names that `file` imports from outside the repository.
///
/// An import that merely could not be followed is not external: the module must be one that the
/// repository cannot hold.
fn external_names(
    idx: &WorkspaceIndex<'_>,
    file: &ResolvedFileInput,
    in_repo: &mut HashMap<String, bool>,
) -> HashSet<String> {
    let mut out = HashSet::new();
    let facts = &file.file_facts;
    let resolves = |module: &str| resolve_import_specifier(idx, file, module).is_some();
    match file.language.as_str() {
        "go" => {
            for imp in &facts.imports {
                let path = imp.module_path.trim_matches('"');
                if path.is_empty() || path.starts_with('.') || resolves(path) {
                    continue;
                }
                let name = imp.alias.clone().or_else(|| go_package_name(path).map(str::to_owned));
                out.extend(name.filter(|n| !matches!(n.as_str(), "_" | ".")));
            }
        }
        "rust" => {
            for b in &facts.import_bindings {
                let head = b.module.trim_start_matches("::").split("::").next().unwrap_or("");
                if idx.links.is_external_crate(file.pkg_id, head) && !idx.pkg_by_name.contains_key(head) {
                    out.insert(b.local.clone());
                }
            }
        }
        "python" => {
            // Python finds a module next to the script that runs, or in a source root.
            let mut dirs = vec![String::new(), "src".to_owned()];
            let mut dir = parent_posix_dir(&file.rel_path);
            while !dir.is_empty() {
                dirs.push(dir.to_owned());
                dirs.push(format!("{dir}/src"));
                dir = parent_posix_dir(dir);
            }
            let mut check = |module: &str| {
                let head = module.split('.').next().unwrap_or(module);
                !head.is_empty()
                    && !resolves(module)
                    && !dirs.iter().any(|base| {
                        *in_repo.entry(join_prefix(base, head)).or_insert_with(|| {
                            let path = idx.repo_root.join(base).join(head);
                            path.is_dir() || path.with_extension("py").is_file()
                        })
                    })
            };
            for b in &facts.import_bindings {
                if check(&b.module) {
                    out.insert(b.local.clone());
                }
            }
            // `import os, logging` and `import os.path` bind the first segment.
            for eref in file.refs.iter().filter(|r| r.edge_kind == EdgeKind::Imports) {
                let is_from_import = facts.import_bindings.iter().any(|b| {
                    b.exported.is_some() && (b.local == eref.target_name || b.module == eref.target_name)
                });
                if !is_from_import && check(&eref.target_name) {
                    let head = eref.target_name.split('.').next().unwrap_or("");
                    out.insert(head.to_owned());
                }
            }
        }
        _ if is_js_ts_family(file.lang_code) => {
            for b in &facts.import_bindings {
                let mut parts = b.module.splitn(3, '/');
                let first = parts.next().unwrap_or("");
                let name = match (first.starts_with('@'), parts.next()) {
                    (true, Some(second)) => format!("{first}/{second}"),
                    _ => first.to_owned(),
                };
                if idx.links.is_external_npm(&name) && !resolves(&b.module) {
                    out.insert(b.local.clone());
                }
            }
        }
        _ => {}
    }
    out
}

/// Name under which Go code uses an imported package: `yaml` for `gopkg.in/yaml.v3`.
fn go_package_name(path: &str) -> Option<&str> {
    let mut segments = path.rsplit('/');
    let last = segments.next()?;
    let is_version =
        last.strip_prefix('v').is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()));
    let name = if is_version { segments.next().unwrap_or(last) } else { last };
    Some(name.split('.').next().unwrap_or(name))
}

#[derive(Debug, Default)]
pub(crate) struct ModuleExportGraph {
    /// `fid -> default_export_name` (from `file.file_facts.default_export` or `NODE_FLAG_DEFAULT_EXPORT`).
    default_export_by_file: HashMap<FileId, String>,
    /// Wildcard re-export targets: `fid -> [target_fid, ...]` (`export *`, Python `from m import *`, barrels).
    wildcard_reexports: HashMap<FileId, Vec<FileId>>,
    /// Named / aliased / default re-exports: `(fid, exported_name) -> [(target_fid, imported_name), ...]`.
    named_reexports: HashMap<(FileId, String), Vec<(FileId, String)>>,
    /// Namespace re-exports: `(fid, exported_ns) -> [target_fid, ...]` (`export * as ns from './t'`).
    namespace_reexports: HashMap<(FileId, String), Vec<FileId>>,
}

impl ModuleExportGraph {
    fn lookup_direct_split(
        idx: &WorkspaceIndex<'_>,
        fid: FileId,
        symbol_name: &str,
    ) -> (Vec<NodeId>, Vec<NodeId>) {
        let mut local_real = Vec::new();
        let mut local_shim = Vec::new();
        let candidates = idx
            .exported_by_file_and_name
            .get(&(fid, symbol_name.to_owned()))
            .or_else(|| idx.by_file_and_name.get(&(fid, symbol_name.to_owned())));
        if let Some(nids) = candidates {
            for &nid in nids {
                if idx.node_by_id.get(&nid).is_some_and(|s| {
                    !matches!(s.kind, NodeKind::File | NodeKind::Import | NodeKind::Export)
                }) {
                    local_real.push(nid);
                } else {
                    local_shim.push(nid);
                }
            }
        }
        (local_real, local_shim)
    }

    fn lookup(
        &self,
        idx: &WorkspaceIndex<'_>,
        start_files: &[FileId],
        symbol_name: &str,
    ) -> Vec<NodeId> {
        let mut visited: HashSet<(FileId, String)> = HashSet::new();
        let mut queue: VecDeque<(FileId, String, usize)> = VecDeque::new();
        for &fid in start_files {
            if visited.insert((fid, symbol_name.to_owned())) {
                queue.push_back((fid, symbol_name.to_owned(), 0));
            }
        }

        let mut found = Vec::new();
        let mut shim_fallback = Vec::new();
        while let Some((fid, name, depth)) = queue.pop_front() {
            if name == "default" {
                if let Some(def_name) = self.default_export_by_file.get(&fid) {
                    let (local_real, local_shim) = Self::lookup_direct_split(idx, fid, def_name);
                    if !local_real.is_empty() {
                        found.extend(local_real);
                        continue;
                    }
                    if !local_shim.is_empty() {
                        shim_fallback.extend(local_shim);
                    }
                    // `import Foo from './x'; export default Foo;` -> chase local re-export if any.
                    if depth < MAX_REEXPORT_DEPTH && visited.insert((fid, def_name.clone())) {
                        queue.push_back((fid, def_name.clone(), depth + 1));
                    }
                }
            } else {
                let (local_real, local_shim) = Self::lookup_direct_split(idx, fid, &name);
                if !local_real.is_empty() {
                    found.extend(local_real.iter().copied());
                    // If `pub = y` in Python (or `exports.pub = y`) created a local Variable /
                    // Constant / Property alias node alongside a same-file `named_reexports` entry
                    // pointing to the underlying function/class `y`, also chase `(fid, y)` so both
                    // `simulate pub` and `simulate y` find callers of `pub`.
                    let all_alias_holders = local_real.iter().all(|nid| {
                        idx.node_by_id.get(nid).is_some_and(|s| {
                            matches!(
                                s.kind,
                                NodeKind::Variable | NodeKind::Constant | NodeKind::Property
                            )
                        })
                    });
                    if all_alias_holders
                        && depth < MAX_REEXPORT_DEPTH
                        && let Some(entries) = self.named_reexports.get(&(fid, name.clone()))
                    {
                        for (tfid, orig) in entries {
                            if *tfid == fid && orig != &name && visited.insert((*tfid, orig.clone()))
                            {
                                queue.push_back((*tfid, orig.clone(), depth + 1));
                            }
                        }
                    }
                    continue;
                }
                if !local_shim.is_empty() {
                    shim_fallback.extend(local_shim);
                }
            }

            if depth >= MAX_REEXPORT_DEPTH {
                continue;
            }
            if let Some(entries) = self.named_reexports.get(&(fid, name.clone())) {
                for (tfid, orig) in entries {
                    if visited.insert((*tfid, orig.clone())) {
                        queue.push_back((*tfid, orig.clone(), depth + 1));
                    }
                }
            } else if name != "default"
                && let Some(next_files) = self.wildcard_reexports.get(&fid)
            {
                // In ESM, explicit named re-exports shadow `export *`, and `export *`
                // re-exports named exports (not `default`, unless explicitly forwarded).
                for &nfid in next_files {
                    if visited.insert((nfid, name.clone())) {
                        queue.push_back((nfid, name.clone(), depth + 1));
                    }
                }
            }
        }
        if found.is_empty() {
            found = shim_fallback;
        }
        found.sort();
        found.dedup();
        found
    }

    fn lookup_namespace(&self, start_files: &[FileId], ns_name: &str) -> Vec<FileId> {
        let mut out = Vec::new();
        let mut visited: HashSet<(FileId, String)> = HashSet::new();
        let mut queue: VecDeque<(FileId, String, usize)> = VecDeque::new();
        for &fid in start_files {
            if visited.insert((fid, ns_name.to_owned())) {
                queue.push_back((fid, ns_name.to_owned(), 0));
            }
        }
        while let Some((fid, cur_name, depth)) = queue.pop_front() {
            if let Some(targets) = self.namespace_reexports.get(&(fid, cur_name.clone())) {
                out.extend(targets.iter().copied());
            }
            if depth >= MAX_REEXPORT_DEPTH {
                continue;
            }
            if let Some(entries) = self.named_reexports.get(&(fid, cur_name.clone())) {
                for (tfid, orig) in entries {
                    if visited.insert((*tfid, orig.clone())) {
                        queue.push_back((*tfid, orig.clone(), depth + 1));
                    }
                }
            } else if let Some(next_files) = self.wildcard_reexports.get(&fid) {
                for &nfid in next_files {
                    if visited.insert((nfid, cur_name.clone())) {
                        queue.push_back((nfid, cur_name.clone(), depth + 1));
                    }
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }
}

fn build_import_table(
    idx: &WorkspaceIndex<'_>,
    files: &[ResolvedFileInput],
) -> (HashMap<FileId, FileImportBindings>, ModuleExportGraph) {
    let mut export_graph = ModuleExportGraph::default();
    for file in files {
        if let Some(def_name) = file.file_facts.default_export.as_deref() {
            export_graph
                .default_export_by_file
                .insert(file.file_id, def_name.to_owned());
        } else if let Some(sym) = file
            .nodes
            .iter()
            .find(|s| (s.flags & NODE_FLAG_DEFAULT_EXPORT) != 0)
        {
            export_graph
                .default_export_by_file
                .insert(file.file_id, sym.name.clone());
        }
    }

    // First pass: resolve direct wildcard, named/aliased, and namespace re-exports.
    for file in files {
        let barrel = is_barrel_file(&file.rel_path);
        let has_py_star = file.language == "python"
            && file
                .file_facts
                .imports
                .iter()
                .any(|imp| imp.imported_names.iter().any(|n| n == "*"));
        let has_reexports = !file.file_facts.reexports.is_empty();
        let has_exports = file.refs.iter().any(|r| r.edge_kind == EdgeKind::Exports)
            || file.nodes.iter().any(|n| n.kind == NodeKind::Export);

        // Local `export default importedIdent` (where `importedIdent` came from an import binding)
        if let Some(def_name) = export_graph.default_export_by_file.get(&file.file_id).cloned()
            && !idx
                .by_file_and_name
                .contains_key(&(file.file_id, def_name.clone()))
            && let Some(b) = file
                .file_facts
                .import_bindings
                .iter()
                .find(|b| b.local == def_name)
            && let Some(targets) = resolve_import_specifier(idx, file, &b.module)
        {
            let orig = b.exported.clone().unwrap_or_else(|| "default".to_owned());
            let entry = export_graph
                .named_reexports
                .entry((file.file_id, "default".to_owned()))
                .or_default();
            for tfid in targets {
                if tfid != file.file_id {
                    entry.push((tfid, orig.clone()));
                }
            }
        }

        // Python `from mod import nm as again` exposes `again` on this module's namespace,
        // enabling downstream `from re2 import again` (including through `__init__.py`).
        // Function-local imports (`scope_lines` / `scope_span`) never expose module-level names.
        if file.language == "python" {
            for b in &file.file_facts.import_bindings {
                if b.scope_lines.is_some() || b.scope_span.is_some() {
                    continue;
                }
                let Some(orig) = b.exported.as_deref().filter(|e| *e != "*") else {
                    continue;
                };
                if let Some(targets) = resolve_import_specifier(idx, file, &b.module) {
                    let entry = export_graph
                        .named_reexports
                        .entry((file.file_id, b.local.clone()))
                        .or_default();
                    for tfid in targets {
                        if tfid != file.file_id {
                            entry.push((tfid, orig.to_owned()));
                        }
                    }
                }
            }
        }

        if has_reexports {
            for rx in &file.file_facts.reexports {
                if let Some(mod_path) = rx.module.as_deref() {
                    let Some(targets) = resolve_import_specifier(idx, file, mod_path) else {
                        continue;
                    };
                    if rx.imported == "*" && rx.exported == "*" {
                        export_graph
                            .wildcard_reexports
                            .entry(file.file_id)
                            .or_default()
                            .extend(targets.into_iter().filter(|&t| t != file.file_id));
                    } else if rx.imported == "*" {
                        export_graph
                            .namespace_reexports
                            .entry((file.file_id, rx.exported.clone()))
                            .or_default()
                            .extend(targets.into_iter().filter(|&t| t != file.file_id));
                    } else {
                        let entry = export_graph
                            .named_reexports
                            .entry((file.file_id, rx.exported.clone()))
                            .or_default();
                        for tfid in targets {
                            if tfid != file.file_id {
                                entry.push((tfid, rx.imported.clone()));
                            }
                        }
                    }
                } else {
                    // Local `export { a as b }`, `export { imported as b }`, or `import * as N from './t'; export { N }`.
                    if let Some(b) = file
                        .file_facts
                        .import_bindings
                        .iter()
                        .find(|b| b.local == rx.imported)
                        && let Some(targets) = resolve_import_specifier(idx, file, &b.module)
                    {
                        if b.exported.as_deref() == Some("*") {
                            export_graph
                                .namespace_reexports
                                .entry((file.file_id, rx.exported.clone()))
                                .or_default()
                                .extend(targets.into_iter().filter(|&t| t != file.file_id));
                        } else {
                            let orig = b.exported.clone().unwrap_or_else(|| "default".to_owned());
                            let entry = export_graph
                                .named_reexports
                                .entry((file.file_id, rx.exported.clone()))
                                .or_default();
                            for tfid in targets {
                                if tfid != file.file_id {
                                    entry.push((tfid, orig.clone()));
                                }
                            }
                        }
                    } else if rx.imported != rx.exported {
                        export_graph
                            .named_reexports
                            .entry((file.file_id, rx.exported.clone()))
                            .or_default()
                            .push((file.file_id, rx.imported.clone()));
                    }
                }
            }
        }

        if file.language == "python" {
            for imp in &file.file_facts.imports {
                if imp.imported_names.iter().any(|n| n == "*")
                    && let Some(target_files) = resolve_import_specifier(idx, file, &imp.module_path)
                {
                    export_graph
                        .wildcard_reexports
                        .entry(file.file_id)
                        .or_default()
                        .extend(target_files.into_iter().filter(|&t| t != file.file_id));
                }
            }
            continue;
        }

        if !barrel && !has_exports && !has_py_star {
            continue;
        }
        // For JS/TS files whose export surface was parsed into `file_facts.reexports` or
        // `default_export`, never promote coarse `imports`/`refs` `Exports` edges into
        // `wildcard_reexports` (e.g. a mixed barrel `export * from './m'; export { default } from './n'`
        // carries an `Exports` edge to `n.ts` for dependency tracking, not a wildcard re-export).
        let js_surface_parsed = is_js_ts_family(file.lang_code)
            && (has_reexports || file.file_facts.default_export.is_some());
        if !js_surface_parsed {
            for imp in &file.file_facts.imports {
                let py_star_line =
                    file.language == "python" && imp.imported_names.iter().any(|n| n == "*");
                let line_is_reexport = barrel
                    || py_star_line
                    || file
                        .refs
                        .iter()
                        .any(|r| r.edge_kind == EdgeKind::Exports && r.line == imp.line)
                    || file
                        .nodes
                        .iter()
                        .any(|n| n.kind == NodeKind::Export && n.start_line == imp.line);
                if line_is_reexport {
                    if let Some(target_files) = resolve_import_specifier(idx, file, &imp.module_path) {
                        export_graph
                            .wildcard_reexports
                            .entry(file.file_id)
                            .or_default()
                            .extend(target_files);
                    } else if let Some((mod_prefix, _)) = split_last_path_symbol(&imp.module_path)
                        && let Some(target_files) = resolve_import_specifier(idx, file, mod_prefix)
                    {
                        export_graph
                            .wildcard_reexports
                            .entry(file.file_id)
                            .or_default()
                            .extend(target_files);
                    }
                }
            }
            if has_exports {
                for eref in &file.refs {
                    if eref.edge_kind == EdgeKind::Exports {
                        if let Some(targets) = resolve_import_specifier(idx, file, &eref.target_name) {
                            export_graph
                                .wildcard_reexports
                                .entry(file.file_id)
                                .or_default()
                                .extend(targets);
                        } else if let Some((mod_prefix, _)) = split_last_path_symbol(&eref.target_name)
                            && let Some(targets) = resolve_import_specifier(idx, file, mod_prefix)
                        {
                            export_graph
                                .wildcard_reexports
                                .entry(file.file_id)
                                .or_default()
                                .extend(targets);
                        }
                    }
                }
            }
        }
    }
    for v in export_graph.wildcard_reexports.values_mut() {
        v.sort();
        v.dedup();
    }
    for v in export_graph.named_reexports.values_mut() {
        v.sort();
        v.dedup();
    }
    for v in export_graph.namespace_reexports.values_mut() {
        v.sort();
        v.dedup();
    }

    let file_by_id: HashMap<FileId, &ResolvedFileInput> =
        files.iter().map(|f| (f.file_id, f)).collect();
    let mut table: HashMap<FileId, FileImportBindings> = HashMap::with_capacity(files.len());
    let mut in_repo: HashMap<String, bool> = HashMap::new();

    for file in files {
        let mut bindings = FileImportBindings::default();
        let mut seen_files: HashSet<FileId> = HashSet::new();

        // 0. Explicit JS/TS `ReexportFact`s (`export * from`, `export { a as b } from`,
        //    and 2-step `import { nm } from './t'; export { nm as Again };` / `export default nm;`):
        //    record File->File `Imports` + `Exports` and File->Symbol `Imports` + `Exports`
        //    on the re-exporting file so `impact::affected_files`, snapshot-slice hydration,
        //    compaction, worktrees, and `simulate remove` always track re-export chains.
        for rx in &file.file_facts.reexports {
            let Some(mod_path) = rx.module.as_deref() else {
                if let Some(b) = file
                    .file_facts
                    .import_bindings
                    .iter()
                    .find(|b| b.local == rx.imported)
                    && let Some(target_files) = resolve_import_specifier(idx, file, &b.module)
                {
                    record_file_import_targets(
                        idx,
                        file,
                        &target_files,
                        rx.line,
                        &mut bindings,
                        &mut seen_files,
                    );
                    for &tfid in &target_files {
                        if tfid != file.file_id
                            && let Some(&tfnid) = idx.file_node_by_file.get(&tfid)
                        {
                            bindings.symbol_export_edges.push((tfnid, rx.line));
                        }
                    }
                    let orig = b.exported.as_deref().unwrap_or("default");
                    if orig != "*" {
                        let syms = export_graph.lookup(idx, &target_files, orig);
                        for &snid in &syms {
                            bindings.symbol_import_edges.push((snid, rx.line));
                            bindings.symbol_export_edges.push((snid, rx.line));
                        }
                    }
                } else {
                    let syms = export_graph.lookup(idx, &[file.file_id], &rx.exported);
                    for &snid in &syms {
                        bindings.symbol_export_edges.push((snid, rx.line));
                    }
                }
                continue;
            };
            let Some(target_files) = resolve_import_specifier(idx, file, mod_path) else {
                continue;
            };
            record_file_import_targets(
                idx,
                file,
                &target_files,
                rx.line,
                &mut bindings,
                &mut seen_files,
            );
            for &tfid in &target_files {
                if tfid != file.file_id
                    && let Some(&tfnid) = idx.file_node_by_file.get(&tfid)
                {
                    bindings.symbol_export_edges.push((tfnid, rx.line));
                }
            }
            if rx.imported != "*" {
                let syms = export_graph.lookup(idx, &target_files, &rx.imported);
                if !syms.is_empty() {
                    for &snid in &syms {
                        bindings.symbol_import_edges.push((snid, rx.line));
                        bindings.symbol_export_edges.push((snid, rx.line));
                    }
                } else {
                    for ns_fid in export_graph.lookup_namespace(&target_files, &rx.imported) {
                        if ns_fid != file.file_id
                            && let Some(&tfnid) = idx.file_node_by_file.get(&ns_fid)
                        {
                            bindings.symbol_export_edges.push((tfnid, rx.line));
                        }
                    }
                }
            }
        }

        // 0b. 2-step default re-export: `import { nm } from './t'; export default nm;`
        if let Some(def_name) = export_graph.default_export_by_file.get(&file.file_id)
            && !idx
                .by_file_and_name
                .contains_key(&(file.file_id, def_name.clone()))
            && let Some(b) = file
                .file_facts
                .import_bindings
                .iter()
                .find(|b| b.local == *def_name)
            && let Some(target_files) = resolve_import_specifier(idx, file, &b.module)
        {
            let line = file
                .file_facts
                .imports
                .iter()
                .find(|imp| imp.module_path == b.module)
                .map(|imp| imp.line)
                .unwrap_or(1);
            record_file_import_targets(
                idx,
                file,
                &target_files,
                line,
                &mut bindings,
                &mut seen_files,
            );
            for &tfid in &target_files {
                if tfid != file.file_id
                    && let Some(&tfnid) = idx.file_node_by_file.get(&tfid)
                {
                    bindings.symbol_export_edges.push((tfnid, line));
                }
            }
            let orig = b.exported.as_deref().unwrap_or("default");
            if orig != "*" {
                let syms = export_graph.lookup(idx, &target_files, orig);
                for &snid in &syms {
                    bindings.symbol_import_edges.push((snid, line));
                    bindings.symbol_export_edges.push((snid, line));
                }
            }
        }

        let is_fn_scoped_py_line = |line: u32| -> bool {
            file.language == "python"
                && file.nodes.iter().any(|n| {
                    matches!(n.kind, NodeKind::Function | NodeKind::Method)
                        && line > n.start_line
                        && line <= n.end_line
                })
        };

        // 1. From single-pass `FileFacts.imports`
        for imp in &file.file_facts.imports {
            let Some(target_files) = resolve_import_specifier(idx, file, &imp.module_path) else {
                continue;
            };
            if is_fn_scoped_py_line(imp.line) {
                for &tfid in &target_files {
                    if tfid != file.file_id {
                        bindings.file_import_edges.push((tfid, imp.line));
                    }
                }
                continue;
            }
            record_file_import_targets(idx, file, &target_files, imp.line, &mut bindings, &mut seen_files);

            // Namespace / module alias binding
            if let Some(alias) = imp.alias.as_deref()
                && !alias.is_empty()
            {
                if file.language == "go" && alias == "." {
                    // Go dot import (`import . "ex/t"`): expose all exported symbols of the
                    // target package unqualified in `named_bindings`.
                    for &tfid in &target_files {
                        if let Some(nids) = idx.nodes_by_file.get(&tfid) {
                            for &nid in nids {
                                if let Some(sym) = idx.node_by_id.get(&nid)
                                    && sym.is_exported
                                    && !matches!(
                                        sym.kind,
                                        NodeKind::File | NodeKind::Import | NodeKind::Export
                                    )
                                {
                                    bindings
                                        .named_bindings
                                        .entry(sym.name.clone())
                                        .or_default()
                                        .push(nid);
                                }
                            }
                        }
                    }
                    continue;
                }
                bindings
                    .namespace_bindings
                    .entry(alias.to_owned())
                    .or_default()
                    .extend(target_files.iter().copied());
                // Default import can also bind a symbol directly if the target exports a
                // default export (checked first for JS/TS) or a matching named symbol.
                if imp.is_default {
                    let mut syms = if is_js_ts_family(file.lang_code) {
                        export_graph.lookup(idx, &target_files, "default")
                    } else {
                        Vec::new()
                    };
                    if syms.is_empty() && !is_js_ts_family(file.lang_code) {
                        syms = export_graph.lookup(idx, &target_files, alias);
                    }
                    if !syms.is_empty() {
                        for &snid in &syms {
                            bindings.symbol_import_edges.push((snid, imp.line));
                        }
                        bindings
                            .named_bindings
                            .entry(alias.to_owned())
                            .or_default()
                            .extend(syms);
                    }
                }
            } else if file.language == "python"
                && imp.imported_names.is_empty()
                && imp.module_path.contains('.')
            {
                // `import app.utils` binds the dotted attribute path `app.utils` (NOT bare
                // `utils`, which would collide with `lib/utils.py`).
                bindings
                    .namespace_bindings
                    .entry(imp.module_path.clone())
                    .or_default()
                    .extend(target_files.iter().copied());
            } else if let Some(last_seg) = module_tail_segment(&imp.module_path) {
                bindings
                    .namespace_bindings
                    .entry(last_seg.to_owned())
                    .or_default()
                    .extend(target_files.iter().copied());
            }

            // Named imports (`import { a, b } from './mod'`, `use crate::foo::{a, b}`)
            let py_star_line =
                file.language == "python" && imp.imported_names.iter().any(|n| n == "*");
            let is_reexport_line = is_barrel_file(&file.rel_path)
                || py_star_line
                || file
                    .file_facts
                    .reexports
                    .iter()
                    .any(|r| r.line == imp.line && r.module.is_some())
                || file
                    .refs
                    .iter()
                    .any(|r| r.edge_kind == EdgeKind::Exports && r.line == imp.line)
                || file
                    .nodes
                    .iter()
                    .any(|n| n.kind == NodeKind::Export && n.start_line == imp.line);
            for name in &imp.imported_names {
                let (orig_name, local_name) = split_import_alias(name);
                if orig_name == "*" {
                    if is_reexport_line {
                        for &tfid in &target_files {
                            if tfid != file.file_id
                                && let Some(&tfnid) = idx.file_node_by_file.get(&tfid)
                            {
                                bindings.symbol_export_edges.push((tfnid, imp.line));
                            }
                        }
                    }
                    // Wildcard import: expose all exported definitions from target files,
                    // following local barrel re-export chains up to `MAX_REEXPORT_DEPTH`.
                    let mut wvisited: HashSet<FileId> = HashSet::new();
                    let mut wqueue: VecDeque<(FileId, usize)> = VecDeque::new();
                    for &tfid in &target_files {
                        if wvisited.insert(tfid) {
                            wqueue.push_back((tfid, 0));
                        }
                    }
                    while let Some((tfid, depth)) = wqueue.pop_front() {
                        let target_file = file_by_id.get(&tfid).copied();
                        let is_py_target = target_file
                            .is_some_and(|tf| tf.language == "python")
                            || file.language == "python";
                        let py_all = target_file.and_then(|tf| tf.file_facts.py_all.as_deref());
                        let allows_py_name = |name: &str| -> bool {
                            match py_all {
                                Some(list) => list.iter().any(|allowed| allowed == name),
                                None => !name.starts_with('_'),
                            }
                        };
                        if let Some(nids) = idx.nodes_by_file.get(&tfid) {
                            for &nid in nids {
                                if let Some(sym) = idx.node_by_id.get(&nid)
                                    && !matches!(
                                        sym.kind,
                                        NodeKind::File
                                            | NodeKind::Import
                                            | NodeKind::Export
                                            | NodeKind::Parameter
                                    )
                                {
                                    let wildcard_visible = if is_py_target {
                                        owner_name_from_qname(&sym.qualified_name, &sym.name)
                                            .is_none()
                                            && allows_py_name(&sym.name)
                                    } else {
                                        sym.is_exported
                                    };
                                    if wildcard_visible {
                                        bindings
                                            .named_bindings
                                            .entry(sym.name.clone())
                                            .or_default()
                                            .push(nid);
                                    }
                                }
                            }
                        }
                        if is_py_target {
                            // Also expose re-exported names from `pkg/__init__.py` (e.g.
                            // `from .sub import f` followed by `from pkg import *`).
                            for ((rfid, exported_name), targets) in &export_graph.named_reexports {
                                if *rfid != tfid || !allows_py_name(exported_name) {
                                    continue;
                                }
                                let syms = export_graph.lookup(idx, &[tfid], exported_name);
                                if !syms.is_empty() {
                                    bindings
                                        .named_bindings
                                        .entry(exported_name.clone())
                                        .or_default()
                                        .extend(syms);
                                } else {
                                    for (nfid, orig) in targets {
                                        if let Some(nids) =
                                            idx.by_file_and_name.get(&(*nfid, orig.clone()))
                                        {
                                            bindings
                                                .named_bindings
                                                .entry(exported_name.clone())
                                                .or_default()
                                                .extend(nids.iter().copied());
                                        }
                                    }
                                }
                            }
                        }
                        if depth < MAX_REEXPORT_DEPTH
                            && let Some(next_files) = export_graph.wildcard_reexports.get(&tfid)
                        {
                            for &nfid in next_files {
                                if wvisited.insert(nfid) {
                                    wqueue.push_back((nfid, depth + 1));
                                }
                            }
                        }
                    }
                    continue;
                }
                let syms = export_graph.lookup(idx, &target_files, orig_name);
                for &snid in &syms {
                    bindings.symbol_import_edges.push((snid, imp.line));
                    if is_reexport_line {
                        bindings.symbol_export_edges.push((snid, imp.line));
                    }
                }
                if !syms.is_empty() {
                    bindings
                        .named_bindings
                        .entry(local_name.to_owned())
                        .or_default()
                        .extend(syms);
                } else {
                    let ns_files = export_graph.lookup_namespace(&target_files, orig_name);
                    if !ns_files.is_empty() {
                        bindings
                            .namespace_bindings
                            .entry(local_name.to_owned())
                            .or_default()
                            .extend(ns_files);
                    }
                }
            }
        }

        // 2. Also inspect `ExtractedRef` with `EdgeKind::Imports` (catches language walkers whose
        //    imports may not be mirrored in `FileFacts.imports`).
        for eref in &file.refs {
            if eref.edge_kind != EdgeKind::Imports {
                continue;
            }
            if is_fn_scoped_py_line(eref.line) {
                if let Some(target_files) = resolve_import_specifier(idx, file, &eref.target_name) {
                    for &tfid in &target_files {
                        if tfid != file.file_id {
                            bindings.file_import_edges.push((tfid, eref.line));
                        }
                    }
                }
                continue;
            }
            if let Some(target_files) = resolve_import_specifier(idx, file, &eref.target_name) {
                record_file_import_targets(
                    idx,
                    file,
                    &target_files,
                    eref.line,
                    &mut bindings,
                    &mut seen_files,
                );
                let is_py_dotted_import = file.language == "python"
                    && eref.target_name.contains('.')
                    && file.file_facts.imports.iter().any(|imp| {
                        imp.line == eref.line
                            && imp.module_path == eref.target_name
                            && imp.imported_names.is_empty()
                            && imp.alias.is_none()
                    });
                if is_py_dotted_import {
                    bindings
                        .namespace_bindings
                        .entry(eref.target_name.clone())
                        .or_default()
                        .extend(target_files.iter().copied());
                } else if let Some(last_seg) = module_tail_segment(&eref.target_name) {
                    bindings
                        .namespace_bindings
                        .entry(last_seg.to_owned())
                        .or_default()
                        .extend(target_files.iter().copied());
                    // Java/Kotlin/C# type import (`import p.T`, `import static p.T.*`): record a
                    // symbol-level `Imports` edge to `Class T` so `check --dead` does not flag `T`
                    // as dead, and for Java `import static p.T.*` expose static members of `T`.
                    if matches!(file.language.as_str(), "java" | "kotlin" | "csharp") {
                        for &tfid in &target_files {
                            if let Some(nids) = idx.by_file_and_name.get(&(tfid, last_seg.to_owned())) {
                                for &snid in nids {
                                    if idx
                                        .node_by_id
                                        .get(&snid)
                                        .is_some_and(|s| is_type_node_kind(s.kind))
                                    {
                                        bindings.symbol_import_edges.push((snid, eref.line));
                                    }
                                }
                            }
                        }
                        if file.language == "java" {
                            let is_static_star = file.nodes.iter().any(|n| {
                                n.kind == NodeKind::Import
                                    && n.start_line == eref.line
                                    && n.signature.as_deref().is_some_and(|sig| {
                                        sig.contains("static ") && sig.contains(".*")
                                    })
                            });
                            if is_static_star {
                                for &tfid in &target_files {
                                    if let Some(nids) = idx.nodes_by_file.get(&tfid) {
                                        for &nid in nids {
                                            if let Some(sym) = idx.node_by_id.get(&nid)
                                                && !matches!(
                                                    sym.kind,
                                                    NodeKind::File
                                                        | NodeKind::Import
                                                        | NodeKind::Export
                                                        | NodeKind::Parameter
                                                )
                                                && !is_type_node_kind(sym.kind)
                                            {
                                                bindings
                                                    .named_bindings
                                                    .entry(sym.name.clone())
                                                    .or_default()
                                                    .push(nid);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                // Rust `use crate::foo::bar` where `bar` is a symbol inside `foo.rs`.
                if let Some((mod_prefix, sym_name)) = split_last_path_symbol(&eref.target_name)
                    && let Some(mod_files) = resolve_module_prefix(idx, file, mod_prefix, sym_name)
                {
                    let syms = export_graph.lookup(idx, &mod_files, sym_name);
                    if !syms.is_empty() {
                        for &snid in &syms {
                            bindings.symbol_import_edges.push((snid, eref.line));
                        }
                        bindings
                            .named_bindings
                            .entry(sym_name.to_owned())
                            .or_default()
                            .extend(syms);
                    }
                }
            } else if let Some((mod_prefix, sym_name)) = split_last_path_symbol(&eref.target_name)
                && let Some(mod_files) = resolve_module_prefix(idx, file, mod_prefix, sym_name)
            {
                for &tfid in &mod_files {
                    if tfid != file.file_id && seen_files.insert(tfid) {
                        bindings.imported_files.push(tfid);
                    }
                }
                if file.language == "java"
                    && let Some(owner_seg) = module_tail_segment(mod_prefix)
                {
                    for &tfid in &mod_files {
                        if let Some(nids) = idx.by_file_and_name.get(&(tfid, owner_seg.to_owned())) {
                            for &snid in nids {
                                if idx
                                    .node_by_id
                                    .get(&snid)
                                    .is_some_and(|s| is_type_node_kind(s.kind))
                                {
                                    bindings.symbol_import_edges.push((snid, eref.line));
                                }
                            }
                        }
                    }
                }
                let syms = export_graph.lookup(idx, &mod_files, sym_name);
                if !syms.is_empty() {
                    for &snid in &syms {
                        bindings.symbol_import_edges.push((snid, eref.line));
                    }
                    bindings
                        .named_bindings
                        .entry(sym_name.to_owned())
                        .or_default()
                        .extend(syms);
                }
            }
        }

        // 3. Single-pass `import_bindings` (handles Rust aliases, multiline Python
        //    `from util import (\n helper as h2,\n)`, Python/TS aliases, default imports,
        //    dynamic `import()` / `React.lazy`, and CJS destructuring).
        if file.language == "rust" {
            for b in &file.file_facts.import_bindings {
                let Some(name) = b.exported.as_deref().filter(|e| *e != b.local) else {
                    continue;
                };
                if let Some(targets) =
                    resolve_import_specifier(idx, file, &format!("{}::{name}", b.module))
                {
                    bindings.namespace_bindings.entry(b.local.clone()).or_default().extend(targets);
                }
                if let Some(files) = resolve_module_prefix(idx, file, &b.module, name) {
                    let syms = export_graph.lookup(idx, &files, name);
                    if !syms.is_empty() {
                        bindings.named_bindings.entry(b.local.clone()).or_default().extend(syms);
                    }
                }
            }
        } else if file.language == "python" || is_js_ts_family(file.lang_code) {
            let barrel = is_barrel_file(&file.rel_path);
            for b in &file.file_facts.import_bindings {
                let line = file
                    .file_facts
                    .imports
                    .iter()
                    .find(|imp| {
                        imp.module_path == b.module
                            && (b
                                .exported
                                .as_deref()
                                .is_some_and(|orig| imp.imported_names.iter().any(|n| n == orig))
                                || imp.imported_names.iter().any(|n| n == &b.local)
                                || imp.alias.as_deref() == Some(b.local.as_str()))
                    })
                    .or_else(|| {
                        file.file_facts
                            .imports
                            .iter()
                            .find(|imp| imp.module_path == b.module)
                    })
                    .map(|imp| imp.line)
                    .or_else(|| {
                        file.refs
                            .iter()
                            .find(|r| r.edge_kind == EdgeKind::Imports && r.target_name == b.module)
                            .map(|r| r.line)
                    })
                    .unwrap_or(1);
                let is_reexport_line = barrel
                    || file
                        .refs
                        .iter()
                        .any(|r| r.edge_kind == EdgeKind::Exports && r.line == line)
                    || file
                        .nodes
                        .iter()
                        .any(|n| n.kind == NodeKind::Export && n.start_line == line);
                let scope_win = ScopeWindow::from_binding(b);
                if let Some(target_files) = resolve_import_specifier(idx, file, &b.module) {
                    if scope_win.is_some() {
                        for &tfid in &target_files {
                            if tfid != file.file_id {
                                bindings.file_import_edges.push((tfid, line));
                            }
                        }
                    } else {
                        record_file_import_targets(
                            idx,
                            file,
                            &target_files,
                            line,
                            &mut bindings,
                            &mut seen_files,
                        );
                    }
                    match b.exported.as_deref() {
                        Some(orig_name) if orig_name != "*" => {
                            let syms = export_graph.lookup(idx, &target_files, orig_name);
                            let py_reexport = file.language == "python"
                                && scope_win.is_none()
                                && (barrel || orig_name != b.local);
                            if py_reexport {
                                for &tfid in &target_files {
                                    if tfid != file.file_id
                                        && let Some(&tfnid) = idx.file_node_by_file.get(&tfid)
                                    {
                                        bindings.symbol_export_edges.push((tfnid, line));
                                    }
                                }
                            }
                            for &snid in &syms {
                                bindings.symbol_import_edges.push((snid, line));
                                if is_reexport_line || py_reexport {
                                    bindings.symbol_export_edges.push((snid, line));
                                }
                            }
                            let syms_empty = syms.is_empty();
                            if !syms_empty {
                                if let Some(win) = scope_win {
                                    bindings
                                        .scoped_named_bindings
                                        .push((win, b.local.clone(), syms));
                                } else {
                                    bindings
                                        .named_bindings
                                        .entry(b.local.clone())
                                        .or_default()
                                        .extend(syms);
                                }
                            } else {
                                let ns_files = export_graph.lookup_namespace(&target_files, orig_name);
                                if !ns_files.is_empty() {
                                    if let Some(win) = scope_win {
                                        bindings
                                            .scoped_namespace_bindings
                                            .push((win, b.local.clone(), ns_files));
                                    } else {
                                        bindings
                                            .namespace_bindings
                                            .entry(b.local.clone())
                                            .or_default()
                                            .extend(ns_files);
                                    }
                                }
                            }
                            let mut found_py_sub = false;
                            if file.language == "python"
                                && let Some(sub_files) = resolve_import_specifier(
                                    idx,
                                    file,
                                    &format!("{}.{orig_name}", b.module),
                                )
                            {
                                found_py_sub = true;
                                record_file_import_targets(
                                    idx,
                                    file,
                                    &sub_files,
                                    line,
                                    &mut bindings,
                                    &mut seen_files,
                                );
                                if let Some(win) = scope_win {
                                    bindings
                                        .scoped_namespace_bindings
                                        .push((win, b.local.clone(), sub_files));
                                } else {
                                    bindings
                                        .namespace_bindings
                                        .entry(b.local.clone())
                                        .or_default()
                                        .extend(sub_files);
                                }
                            }
                            if syms_empty
                                && !found_py_sub
                                && export_graph.lookup_namespace(&target_files, orig_name).is_empty()
                                && !b.local.starts_with("__import(")
                                && !idx
                                    .by_file_and_name
                                    .get(&(file.file_id, b.local.clone()))
                                    .is_some_and(|nids| {
                                        nids.iter().any(|n| {
                                            idx.node_by_id
                                                .get(n)
                                                .is_some_and(|s| s.kind != NodeKind::Import)
                                        })
                                    })
                            {
                                if let Some(win) = scope_win {
                                    bindings
                                        .scoped_missing_named
                                        .push((win, b.local.clone()));
                                } else {
                                    bindings.missing_named.insert(b.local.clone());
                                }
                            }
                        }
                        Some(_) => {
                            // Namespace binding (`import * as ns`, `const m = await import('./h')`,
                            // `import('./h').then(m => ...)`, `(await import('./h')).fn()`):
                            // bind module namespace only, never `"default"`.
                            if let Some(win) = ScopeWindow::from_binding(b) {
                                bindings.scoped_namespace_bindings.push((
                                    win,
                                    b.local.clone(),
                                    target_files.clone(),
                                ));
                            } else {
                                bindings
                                    .namespace_bindings
                                    .entry(b.local.clone())
                                    .or_default()
                                    .extend(target_files.iter().copied());
                            }
                        }
                        None => {
                            let scope_win = ScopeWindow::from_binding(b);
                            if let Some(win) = scope_win {
                                bindings.scoped_namespace_bindings.push((
                                    win,
                                    b.local.clone(),
                                    target_files.clone(),
                                ));
                            } else {
                                bindings
                                    .namespace_bindings
                                    .entry(b.local.clone())
                                    .or_default()
                                    .extend(target_files.iter().copied());
                            }
                            if !b.local.starts_with("__import(") {
                                let syms = if is_js_ts_family(file.lang_code) {
                                    export_graph.lookup(idx, &target_files, "default")
                                } else {
                                    export_graph.lookup(idx, &target_files, &b.local)
                                };
                                if !syms.is_empty() {
                                    for &snid in &syms {
                                        bindings.symbol_import_edges.push((snid, line));
                                    }
                                    if let Some(win) = scope_win {
                                        bindings
                                            .scoped_named_bindings
                                            .push((win, b.local.clone(), syms));
                                    } else {
                                        bindings
                                            .named_bindings
                                            .entry(b.local.clone())
                                            .or_default()
                                            .extend(syms);
                                    }
                                } else if is_js_ts_family(file.lang_code)
                                    && file.file_facts.imports.iter().any(|imp| {
                                        imp.is_default
                                            && imp.module_path == b.module
                                            && imp.alias.as_deref() == Some(b.local.as_str())
                                    })
                                    && !idx
                                        .by_file_and_name
                                        .get(&(file.file_id, b.local.clone()))
                                        .is_some_and(|nids| {
                                            nids.iter().any(|n| {
                                                idx.node_by_id
                                                    .get(n)
                                                    .is_some_and(|s| s.kind != NodeKind::Import)
                                            })
                                        })
                                {
                                    // P2-2: Default import `import ghost from './m0'` when `./m0`
                                    // has no default export must not guess an unrelated `ghost`.
                                    if let Some(win) = scope_win {
                                        bindings
                                            .scoped_missing_named
                                            .push((win, b.local.clone()));
                                    } else {
                                        bindings.missing_named.insert(b.local.clone());
                                    }
                                }
                            }
                        }
                    }
                } else if file.language == "python"
                    && let Some(orig_name) = b.exported.as_deref().filter(|n| *n != "*")
                    && let Some(sub_files) =
                        resolve_import_specifier(idx, file, &format!("{}.{orig_name}", b.module))
                {
                    record_file_import_targets(
                        idx,
                        file,
                        &sub_files,
                        line,
                        &mut bindings,
                        &mut seen_files,
                    );
                    bindings
                        .namespace_bindings
                        .entry(b.local.clone())
                        .or_default()
                        .extend(sub_files);
                }
            }
        }
        bindings.external = external_names(idx, file, &mut in_repo);

        // Deduplicate binding lists deterministically.
        for v in bindings.named_bindings.values_mut() {
            v.sort();
            v.dedup();
        }
        for v in bindings.namespace_bindings.values_mut() {
            v.sort();
            v.dedup();
        }
        bindings.imported_files.sort();
        bindings.imported_files.dedup();
        bindings.file_import_edges.sort();
        bindings.file_import_edges.dedup();
        bindings.symbol_import_edges.sort();
        bindings.symbol_import_edges.dedup();
        bindings.symbol_export_edges.sort();
        bindings.symbol_export_edges.dedup();

        table.insert(file.file_id, bindings);
    }

    (table, export_graph)
}

/// A Rust path that starts at `crate`, `self` or `super`, as the module directory it leads to.
struct RustPath<'a> {
    /// Directories that hold the submodules of the module the leading keywords name.
    bases: Vec<String>,
    /// Segments after the leading keywords.
    rest: Vec<&'a str>,
}

impl<'a> RustPath<'a> {
    fn parse(spec: &'a str, caller_rel_path: &str, pkg_root: &str) -> Option<Self> {
        let mut segments = spec.split("::").peekable();
        let bases = match segments.next()? {
            "crate" => vec![join_prefix(pkg_root, "src"), pkg_root.to_owned()],
            first @ ("self" | "super") => {
                let mut dir = rust_module_dir(caller_rel_path);
                if first == "super" {
                    dir = parent_posix_dir(dir);
                }
                while segments.next_if_eq(&"super").is_some() {
                    dir = parent_posix_dir(dir);
                }
                vec![dir.to_owned()]
            }
            _ => return None,
        };
        Some(Self { bases, rest: segments.collect() })
    }

    /// `super`, `crate`, ...: the path names a module by its position only.
    fn is_module_only(&self) -> bool {
        self.rest.is_empty()
    }

    fn candidates(&self) -> Vec<String> {
        if !self.rest.is_empty() {
            let rel = self.rest.join("/");
            return self.bases.iter().map(|b| join_prefix(b, &rel)).collect();
        }
        self.bases
            .iter()
            .flat_map(|b| {
                ["mod.rs", "lib.rs", "main.rs"]
                    .map(|name| join_prefix(b, name))
                    .into_iter()
                    .chain([format!("{b}.rs")])
            })
            .collect()
    }
}

/// Directory of the submodules of a Rust file: `a/b` for both `a/b.rs` and `a/b/mod.rs`.
pub(crate) fn rust_module_dir(rel_path: &str) -> &str {
    match rel_path.rsplit_once('/').map_or(rel_path, |(_, base)| base) {
        "mod.rs" | "lib.rs" | "main.rs" => parent_posix_dir(rel_path),
        _ => rel_path.strip_suffix(".rs").unwrap_or(rel_path),
    }
}

/// Files of the module `prefix` in an import of `prefix::name`.
fn resolve_module_prefix(
    idx: &WorkspaceIndex<'_>,
    file: &ResolvedFileInput,
    prefix: &str,
    name: &str,
) -> Option<Vec<FileId>> {
    let path = (file.language == "rust")
        .then(|| RustPath::parse(prefix, &file.rel_path, package_root_for(idx, file.pkg_id)))
        .flatten()
        .filter(RustPath::is_module_only);
    let Some(path) = path else {
        return resolve_import_specifier(idx, file, prefix);
    };
    // `use super::name` in an inline module of the file that defines `name`.
    if idx.by_file_and_name.get(&(file.file_id, name.to_owned())).is_some_and(|nids| {
        nids.iter()
            .any(|n| idx.node_by_id.get(n).is_some_and(|s| s.kind != NodeKind::Import))
    }) {
        return None;
    }
    path.candidates()
        .iter()
        .find_map(|c| idx.file_by_path.get(c))
        .map(|&fid| vec![fid])
}

/// An import specifier without its quotes and without the alias of `use a::b as c`.
fn clean_specifier(raw: &str) -> &str {
    let spec = raw.trim().trim_matches('"').trim_matches('\'');
    match spec.split_once(" as ") {
        Some((path, _)) if !path.contains('{') => path.trim(),
        _ => spec,
    }
}

fn resolve_import_specifier(
    idx: &WorkspaceIndex<'_>,
    caller: &ResolvedFileInput,
    raw_spec: &str,
) -> Option<Vec<FileId>> {
    let spec = clean_specifier(raw_spec);
    if spec.is_empty() {
        return None;
    }

    let caller_dir = parent_posix_dir(&caller.rel_path);

    // 1. Relative POSIX imports (`./foo`, `../bar`)
    if spec.starts_with("./") || spec.starts_with("../") {
        let joined = normalize_posix_join(caller_dir, spec)?;
        if let Some(fids) = probe_file_candidates(idx, &joined, &caller.language) {
            return Some(fids);
        }
    }

    // 1b. TypeScript/JavaScript/SvelteKit `tsconfig.json`/`jsconfig.json` path aliases
    //     plus built-in `$lib/*`, `$app/*`, `@/*`, `~/*` conventions.
    if is_js_ts_family(caller.lang_code) {
        let pkg_root = package_root_for(idx, caller.pkg_id);
        for candidate in idx
            .ts_aliases
            .expand_candidates(spec, &caller.rel_path, pkg_root)
        {
            if let Some(fids) = probe_file_candidates(idx, &candidate, &caller.language) {
                return Some(fids);
            }
        }
    }

    // 2. Python leading-dot relative imports (`.utils`, `..models.user`)
    if caller.language == "python" && spec.starts_with('.') {
        let dot_count = spec.bytes().take_while(|&b| b == b'.').count();
        let rest = &spec[dot_count..];
        let mut base = caller_dir.to_owned();
        for _ in 1..dot_count {
            base = parent_posix_dir(&base).to_owned();
        }
        let rel = rest.replace('.', "/");
        let joined = if rel.is_empty() {
            base
        } else if base.is_empty() {
            rel
        } else {
            format!("{base}/{rel}")
        };
        if let Some(fids) = probe_file_candidates(idx, &joined, &caller.language) {
            return Some(fids);
        }
    }

    // 3. Rust `crate::`, `self::`, `super::`, or workspace crate imports
    if caller.language == "rust" || spec.contains("::") {
        if let Some(path) =
            RustPath::parse(spec, &caller.rel_path, package_root_for(idx, caller.pkg_id))
        {
            // A lone `super` also stands for `use super::*` in an inline module, which means
            // this very file. See `resolve_module_prefix` for `super::name`.
            if !path.is_module_only()
                && let Some(fids) = path
                    .candidates()
                    .iter()
                    .find_map(|c| probe_file_candidates(idx, c, &caller.language))
            {
                return Some(fids);
            }
        } else if let Some((crate_name, rest)) = spec.split_once("::")
            && let Some(&target_pkg) = idx.pkg_by_name.get(crate_name)
        {
            let pkg_root = package_root_for(idx, target_pkg);
            let rel_path = rest.replace("::", "/");
            for base in [join_prefix(pkg_root, "src"), pkg_root.to_owned()] {
                let candidate = join_prefix(&base, &rel_path);
                if let Some(fids) = probe_file_candidates(idx, &candidate, &caller.language) {
                    return Some(fids);
                }
            }
        }
    }

    // 4. Workspace/monorepo package imports (`@scope/pkg`, `@scope/pkg/sub`, `pkg-name/sub`)
    for pkg in idx.packages {
        if pkg.name.is_empty() {
            continue;
        }
        if spec == pkg.name {
            for entry in [
                join_prefix(&pkg.root_path, "src/index"),
                join_prefix(&pkg.root_path, "src/lib"),
                join_prefix(&pkg.root_path, "index"),
                join_prefix(&pkg.root_path, "lib"),
                pkg.root_path.clone(),
            ] {
                if let Some(fids) = probe_file_candidates(idx, &entry, &caller.language) {
                    return Some(fids);
                }
            }
        } else if let Some(sub) = spec.strip_prefix(&pkg.name).and_then(|s| s.strip_prefix('/')) {
            for base in [join_prefix(&pkg.root_path, "src"), pkg.root_path.clone()] {
                let candidate = join_prefix(&base, sub);
                if let Some(fids) = probe_file_candidates(idx, &candidate, &caller.language) {
                    return Some(fids);
                }
            }
        }
    }

    // 5. Go directory-based package imports (`module/path/pkg` -> matching directory suffix).
    // Excludes `*_test.go` files because Go package imports never expose test files.
    if caller.language == "go" && spec.contains('/') {
        let mut matched = Vec::new();
        for (dir, fids) in &idx.files_by_dir {
            if !dir.is_empty()
                && (spec == dir
                    || (spec.len() > dir.len()
                        && spec.ends_with(dir.as_str())
                        && spec.as_bytes()[spec.len() - dir.len() - 1] == b'/'))
            {
                for &fid in fids {
                    if !idx.test_files.contains(&fid) {
                        matched.push(fid);
                    }
                }
            }
        }
        if !matched.is_empty() {
            matched.sort();
            matched.dedup();
            return Some(matched);
        }
    }

    // 5b. Python module imports (both dotted `pkg.util` and single-segment `util`) walking
    //     ancestor directories of `caller.rel_path` (e.g. `backend/pkg/reg.py` -> `backend/pkg/util.py`).
    if caller.language == "python" && !spec.starts_with('.') && !spec.contains('/') {
        let slashed = spec.replace('.', "/");
        let mut dir = caller_dir;
        loop {
            for base in [dir.to_owned(), join_prefix(dir, "src")] {
                let candidate = join_prefix(&base, &slashed);
                if let Some(fids) = probe_file_candidates(idx, &candidate, &caller.language) {
                    return Some(fids);
                }
            }
            if dir.is_empty() {
                break;
            }
            dir = parent_posix_dir(dir);
        }
    }

    // 5c. Formal spec (`tla`/`spock`/`lean`) & shell sibling/ancestor imports.
    if matches!(caller.language.as_str(), "tla" | "spock" | "lean" | "shell")
        && !spec.contains('/')
    {
        let slashed = if caller.language == "lean" {
            spec.replace('.', "/")
        } else {
            spec.to_owned()
        };
        let mut dir = caller_dir;
        loop {
            let candidate = join_prefix(dir, &slashed);
            if let Some(fids) = probe_file_candidates(idx, &candidate, &caller.language) {
                return Some(fids);
            }
            if dir.is_empty() {
                break;
            }
            dir = parent_posix_dir(dir);
        }
    }

    // 6. Python / Java / C# dotted module imports (`pkg.sub.mod` -> `pkg/sub/mod.py` / `.java` / `.cs`)
    if spec.contains('.') && !spec.contains('/') && !spec.starts_with('.') {
        let slashed = spec.replace('.', "/");
        if let Some(fids) = probe_file_candidates(idx, &slashed, &caller.language) {
            return Some(fids);
        }
        let pkg_root = package_root_for(idx, caller.pkg_id);
        for base in [
            join_prefix(pkg_root, "src"),
            join_prefix(pkg_root, "src/main/java"),
            pkg_root.to_owned(),
        ] {
            let candidate = join_prefix(&base, &slashed);
            if let Some(fids) = probe_file_candidates(idx, &candidate, &caller.language) {
                return Some(fids);
            }
        }
    }

    // 7. Repo-root-relative path (`src/utils/auth` or exact file path)
    if let Some(fids) = probe_file_candidates(idx, spec, &caller.language) {
        return Some(fids);
    }

    None
}

fn record_file_import_targets(
    idx: &WorkspaceIndex<'_>,
    caller: &ResolvedFileInput,
    target_files: &[FileId],
    line: u32,
    bindings: &mut FileImportBindings,
    seen_files: &mut HashSet<FileId>,
) {
    for &tfid in target_files {
        if tfid != caller.file_id && seen_files.insert(tfid) {
            bindings.imported_files.push(tfid);
        }
    }
    if caller.language == "go" && target_files.len() > 1 {
        // Go imports packages (directories), not individual files. Keep all non-test package
        // files in `imported_files` / `namespace_bindings` so symbol calls resolve accurately,
        // but emit a single canonical package-anchor `Imports` edge instead of O(files_in_pkg)
        // fan-out edges per import statement.
        if let Some(anchor) = pick_go_package_anchor(target_files, caller.file_id, |fid| {
            idx.path_by_file.get(&fid).copied()
        }) {
            bindings.file_import_edges.push((anchor, line));
        }
        return;
    }
    for &tfid in target_files {
        if tfid != caller.file_id {
            bindings.file_import_edges.push((tfid, line));
        }
    }
    if caller.language == "python" {
        for &tfid in target_files {
            let Some(path) = idx.path_by_file.get(&tfid) else { continue };
            for init in package_inits(path) {
                if let Some(&fid) = idx.file_by_path.get(&init)
                    && fid != caller.file_id
                    && runs_init(idx, &caller.rel_path, &init, fid)
                {
                    bindings.file_import_edges.push((fid, line));
                }
            }
        }
    }
}

/// The `__init__.py` files that Python runs before it loads `path`.
pub(crate) fn package_inits(path: &str) -> impl Iterator<Item = String> + '_ {
    let mut dir = if path.ends_with(".py") { parent_posix_dir(path) } else { "" };
    std::iter::from_fn(move || {
        if dir.is_empty() {
            return None;
        }
        let init = format!("{dir}/__init__.py");
        dir = parent_posix_dir(dir);
        Some(init)
    })
}

/// Code inside a package runs after its `__init__.py`. Reporting that as an import would make a
/// cycle of every package whose `__init__.py` imports its own modules.
fn runs_init(idx: &WorkspaceIndex<'_>, caller_path: &str, init: &str, init_fid: FileId) -> bool {
    let is_inside = caller_path
        .strip_prefix(parent_posix_dir(init))
        .is_some_and(|rest| rest.starts_with('/'));
    !is_inside
        || !idx.nodes_by_file.get(&init_fid).into_iter().flatten().any(|n| {
            idx.node_by_id.get(n).is_some_and(|s| s.kind == NodeKind::Import)
        })
}

pub(crate) fn pick_go_package_anchor<'a, F>(
    target_files: &[FileId],
    caller_fid: FileId,
    path_of: F,
) -> Option<FileId>
where
    F: Fn(FileId) -> Option<&'a str>,
{
    let mut best: Option<(u8, &'a str, FileId)> = None;
    for &fid in target_files {
        if fid == caller_fid {
            continue;
        }
        let path = path_of(fid).unwrap_or("");
        let fname = path.rsplit('/').next().unwrap_or(path);
        let dir_name = parent_posix_dir(path)
            .rsplit('/')
            .next()
            .unwrap_or("");
        let prio = if fname == "doc.go" {
            0
        } else if !dir_name.is_empty()
            && fname.strip_suffix(".go").is_some_and(|stem| stem == dir_name)
        {
            1
        } else {
            2
        };
        let cand = (prio, path, fid);
        if best.is_none_or(|b| cand < b) {
            best = Some(cand);
        }
    }
    best.map(|(_, _, fid)| fid)
}

fn probe_file_candidates(
    idx: &WorkspaceIndex<'_>,
    base: &str,
    caller_language: &str,
) -> Option<Vec<FileId>> {
    let trimmed = base.trim_start_matches("./").trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }

    // 1. Exact path match (O(1), zero alloc)
    if let Some(&fid) = idx.file_by_path.get(trimmed) {
        return Some(vec![fid]);
    }

    // 2. Precomputed extensionless stem & index/barrel match (O(1), zero alloc!)
    if let Some(&fid) = idx.file_by_stem.get(trimmed) {
        return Some(vec![fid]);
    }

    // 3. ESM TS `.js`/`.jsx` import pointing to `.ts`/`.tsx`
    if let Some(stem) = trimmed.strip_suffix(".js") {
        if let Some(&fid) = idx.file_by_stem.get(stem) {
            return Some(vec![fid]);
        }
    } else if let Some(stem) = trimmed.strip_suffix(".jsx")
        && let Some(&fid) = idx.file_by_stem.get(stem)
    {
        return Some(vec![fid]);
    }

    // 4. Directory match (Go package directories only; Python/JS/TS directories require
    //    an explicit `__init__.py` or `index.*` barrel registered in `file_by_stem`).
    //    Excludes `*_test.go` files because Go package imports never expose test files.
    if caller_language == "go"
        && let Some(dir_files) = idx.files_by_dir.get(trimmed)
    {
        let non_test: Vec<FileId> = dir_files
            .iter()
            .copied()
            .filter(|fid| !idx.test_files.contains(fid))
            .collect();
        if !non_test.is_empty() {
            return Some(non_test);
        }
    }

    None
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_pass1(
    idx: &WorkspaceIndex<'_>,
    file: &ResolvedFileInput,
    bindings: Option<&FileImportBindings>,
    export_graph: Option<&ModuleExportGraph>,
    supertypes: &HashMap<NodeId, Vec<NodeId>>,
    type_hints: &FileTypeHints,
    var_type_nids: Option<&HashMap<NodeId, Vec<NodeId>>>,
    eref: &ExtractedRef,
    from_nid: NodeId,
) -> Option<(NodeId, EdgeFlags)> {
    let gate = ReceiverGate::new(idx, file, bindings, type_hints, eref, from_nid);
    // Direct `Imports` reference already handled via file/symbol import resolution.
    if eref.edge_kind == EdgeKind::Imports {
        if let Some(targets) = resolve_import_specifier(idx, file, &eref.target_name)
            && let Some(first_fid) = if file.language == "go" {
                pick_go_package_anchor(&targets, file.file_id, |f| idx.path_by_file.get(&f).copied())
            } else {
                targets.first().copied()
            }
            && let Some(&target_file_nid) = idx.file_node_by_file.get(&first_fid)
            && target_file_nid != from_nid
        {
            return Some((target_file_nid, EdgeFlags::NONE));
        }
        return None;
    }

    // 1a'. Rust path from a module keyword (`super::verify()`, `crate::auth::verify()`)
    if file.language == "rust"
        && let Some(recv) = eref.receiver.as_deref()
        && matches!(recv.split("::").next(), Some("super" | "crate" | "self"))
        && (recv != "self")
        && let Some(files) = resolve_module_prefix(idx, file, recv, &eref.target_name)
    {
        let free: Vec<NodeId> = files
            .iter()
            .filter_map(|&f| idx.by_file_and_name.get(&(f, eref.target_name.clone())))
            .flatten()
            .copied()
            .filter(|n| {
                idx.node_by_id.get(n).is_some_and(|s| {
                    owner_name_from_qname(&s.qualified_name, &s.name).is_none()
                        && !matches!(s.kind, NodeKind::File | NodeKind::Import)
                        && is_type_target(idx, file, bindings, eref, s.nid)
                })
            })
            .collect();
        if let Some(best) =
            pick_best_candidate(idx, &free, eref.edge_kind, file.lang_code, from_nid)
        {
            return Some((best, EdgeFlags::NONE));
        }
    }

    if let Some(bindings) = bindings {
        // 1a. Namespace-qualified call/reference (`auth.verify()` or `auth::verify()`)
        if let Some(recv) = eref.receiver.as_deref().filter(|_| !gate.is_rust_value()) {
            let recv_head = recv.split(['.', ':']).next().unwrap_or(recv);
            let exact = bindings.lookup_namespace_at_pos(recv, eref.line, Some(eref.col));
            if let Some(target_files) = exact
                .or_else(|| bindings.lookup_namespace_at_pos(recv_head, eref.line, Some(eref.col)))
            {
                let mut cands = if let Some(eg) = export_graph {
                    eg.lookup(idx, target_files, &eref.target_name)
                } else {
                    let mut v = Vec::new();
                    for &tfid in target_files {
                        if let Some(nids) = idx.exported_by_file_and_name.get(&(tfid, eref.target_name.clone())) {
                            v.extend(nids.iter().copied());
                        } else if let Some(nids) = idx.by_file_and_name.get(&(tfid, eref.target_name.clone())) {
                            v.extend(nids.iter().copied());
                        }
                    }
                    v
                };
                // `auth.get()` on an imported module names a free function; a method, or a call
                // through a longer chain (`auth.items.get()`), still needs receiver evidence.
                cands.retain(|&nid| {
                    idx.node_by_id.get(&nid).is_some_and(|s| {
                        (exact.is_some() && s.kind != NodeKind::Method && gate.active)
                            || gate.admits(s)
                    })
                });
                if let Some(best) = pick_best_candidate(idx, &cands, eref.edge_kind, file.lang_code, from_nid) {
                    return Some((best, EdgeFlags::NONE));
                }
            }

            // Receiver itself is an imported class/struct (`AuthService.verify()` or
            // `AuthService::verify()`) or an imported typed/instantiated singleton variable
            // (`export const api = new Api(); api.req()`).
            if let Some(bound_types) = bindings.lookup_named_at_pos(recv, eref.line, Some(eref.col)) {
                for &type_nid in bound_types {
                    if let Some(member) = lookup_member_direct(idx, type_nid, &eref.target_name)
                        .or_else(|| {
                            find_member_in_supertypes(idx, supertypes, type_nid, &eref.target_name)
                        })
                    {
                        let extra = if is_abstract_interface_kind(idx, type_nid) {
                            EdgeFlags::DYNAMIC
                        } else {
                            EdgeFlags::NONE
                        };
                        return Some((member, extra));
                    }
                    if let Some(inferred_types) = var_type_nids.and_then(|m| m.get(&type_nid)) {
                        for &inferred_nid in inferred_types {
                            if let Some(member) =
                                lookup_member_direct(idx, inferred_nid, &eref.target_name)
                                    .or_else(|| {
                                        find_member_in_supertypes(
                                            idx,
                                            supertypes,
                                            inferred_nid,
                                            &eref.target_name,
                                        )
                                    })
                            {
                                let extra = if is_abstract_interface_kind(idx, inferred_nid) {
                                    EdgeFlags::DYNAMIC
                                } else {
                                    EdgeFlags::NONE
                                };
                                return Some((member, extra));
                            }
                        }
                    }
                }
            }
        }

        // 1b. Direct named import binding (`import { verify } from './auth'; verify()`)
        if eref.receiver.is_none()
            && file.source.call_shapes.of(&eref.target_name, eref.line) != Some(CallShape::OnSelf)
            && let Some(bound_nids) =
                bindings.lookup_named_at_pos(&eref.target_name, eref.line, Some(eref.col))
        {
            let bound: Vec<NodeId> = bound_nids
                .iter()
                .copied()
                .filter(|&n| is_type_target(idx, file, Some(bindings), eref, n))
                .collect();
            if let Some(best) =
                pick_best_candidate(idx, &bound, eref.edge_kind, file.lang_code, from_nid)
            {
                return Some((best, EdgeFlags::NONE));
            }
        }

        // 1c. Unqualified reference matching a unique exported symbol in an explicitly imported file
        if eref.receiver.is_none()
            && !bindings.imported_files.is_empty()
            && !bindings.is_missing_named_at_pos(&eref.target_name, eref.line, Some(eref.col))
            && implicit_own_member(idx, file, supertypes, eref, from_nid).is_none()
            // A definition of the file itself hides what the imported files export.
            && !idx
                .by_file_and_name
                .get(&(file.file_id, eref.target_name.clone()))
                .into_iter()
                .flatten()
                .filter_map(|n| idx.node_by_id.get(n))
                .any(|s| pass5_kind_matches(eref.edge_kind, s.kind) && gate.admits(s))
        {
            let mut imported_cands = Vec::new();
            for &tfid in &bindings.imported_files {
                if let Some(nids) = idx
                    .exported_by_file_and_name
                    .get(&(tfid, eref.target_name.clone()))
                {
                    imported_cands.extend(nids.iter().copied());
                }
            }
            imported_cands.retain(|nid| idx.node_by_id.get(nid).is_some_and(|s| gate.admits(s)));
            if imported_cands.len() == 1 {
                return Some((imported_cands[0], EdgeFlags::NONE));
            }
            if imported_cands.len() > 1
                && let Some(best) =
                    pick_best_candidate(idx, &imported_cands, eref.edge_kind, file.lang_code, from_nid)
            {
                return Some((best, EdgeFlags::NONE));
            }
        }
    }

    // 1d. Exact qualified-name match (`ClassName.method` or `module::func`)
    if let Some(recv) = eref.receiver.as_deref() {
        for sep in ["::", "."] {
            let qname = format!("{recv}{sep}{}", eref.target_name);
            if let Some(cands) = idx.global_by_qname.get(&qname)
                && cands.len() == 1
                && cands[0] != from_nid
                && idx.node_by_id.get(&cands[0]).is_some_and(|s| gate.is_reachable(s))
            {
                return Some((cands[0], EdgeFlags::NONE));
            }
        }
    } else if (eref.target_name.contains("::") || eref.target_name.contains('.'))
        && let Some(cands) = idx.global_by_qname.get(&eref.target_name)
        && cands.len() == 1
        && cands[0] != from_nid
        && idx.node_by_id.get(&cands[0]).is_some_and(|s| gate.is_reachable(s))
    {
        return Some((cands[0], EdgeFlags::NONE));
    }

    None
}

// ============================================================================
// Pass 2: Receiver / Type & Hierarchy Resolution
// ============================================================================

/// Per-file local receiver type hints (`variable_name -> TypeName`).
#[derive(Debug, Default)]
pub(crate) struct FileTypeHints {
    /// Hints scoped to `(enclosing_symbol_name, var_name) -> TypeName`.
    pub(crate) scoped: HashMap<(String, String), String>,
    /// File-wide hints (`var_name -> TypeName`, e.g., fields or top-level bindings).
    pub(crate) file_wide: HashMap<String, String>,
    /// Types of struct/class fields, valid only for a dotted receiver (`self.engine`).
    pub(crate) fields: HashMap<String, String>,
    /// `file_wide` names that are declared at file or class level. The other entries come from
    /// one function's locals and say nothing about a variable of the same name elsewhere.
    pub(crate) declared: HashSet<String>,
    /// Python module variables of a known type, such as `router = APIRouter()`.
    pub(crate) globals: HashSet<String>,
    /// `(variable, type)` of `pg = PanoGraph.init()`.
    pub(crate) factories: HashSet<(String, String)>,
    /// Every name and receiver that the file refers to.
    pub(crate) mentions: HashSet<String>,
    /// Names in the import statements of the file.
    pub(crate) imports: HashSet<String>,
}

impl FileTypeHints {
    /// Declared type of `recv` inside the symbol `scope`, or `None` when only another
    /// function's local variable has that name.
    pub(crate) fn certain_type(&self, scope: Option<&str>, recv: &str) -> Option<&str> {
        let is_member = recv.starts_with("this.") || recv.starts_with("self.");
        let clean = recv
            .strip_prefix("this.")
            .or_else(|| recv.strip_prefix("self."))
            .unwrap_or(recv);
        let scoped = scope.and_then(|s| self.scoped.get(&(s.to_owned(), clean.to_owned())));
        let field = clean
            .rsplit_once('.')
            .map(|(_, tail)| tail)
            .or(is_member.then_some(clean))
            .and_then(|name| self.fields.get(name));
        scoped
            .or(field)
            .or_else(|| {
                self.declared
                    .contains(clean)
                    .then(|| self.file_wide.get(clean))
                    .flatten()
            })
            .map(String::as_str)
    }

    /// [`Self::certain_type`], or the type that another function of the file gives to a variable
    /// of this name when the name says the same: `store` for a `GraphStore`.
    pub(crate) fn likely_type(&self, scope: Option<&str>, recv: &str) -> Option<&str> {
        self.certain_type(scope, recv).or_else(|| {
            let ty = self.file_wide.get(recv)?;
            names_type(recv, ty).then_some(ty.as_str())
        })
    }
}

pub(crate) fn extract_file_receiver_type_hints(file: &ResolvedFileInput) -> FileTypeHints {
    let mut hints = FileTypeHints::default();
    for eref in &file.refs {
        // `View::Tree` is a variant, and says nothing about a type `Tree`.
        let of_type = eref.receiver.as_deref().and_then(receiver_tail);
        if !of_type.is_some_and(|t| t.starts_with(char::is_uppercase)) {
            hints.mentions.insert(eref.target_name.clone());
        }
        if let Some(recv) = &eref.receiver {
            hints.mentions.insert(recv.clone());
        }
        if eref.edge_kind == EdgeKind::Imports {
            hints.imports.insert(eref.target_name.clone());
        }
    }

    // 1. Parse parameter type annotations from function/method signatures
    //    e.g. `fn handle(svc: &UserService)`, `function run(repo: UserRepo)`, `func f(s *Store)`
    for sym in &file.nodes {
        if let Some(sig) = sym.signature.as_deref() {
            if matches!(sym.kind, NodeKind::Function | NodeKind::Method) {
                let is_ts_ctor = is_js_ts_family(file.lang_code) && sym.name == "constructor";
                for (param, ty, is_field_prop) in parse_param_types_with_field_flags(sig) {
                    if is_ts_ctor && is_field_prop {
                        hints.fields.insert(param.clone(), ty.clone());
                    }
                    hints
                        .scoped
                        .insert((sym.name.clone(), param.clone()), ty.clone());
                    hints.file_wide.entry(param).or_insert(ty);
                }
            } else if matches!(sym.kind, NodeKind::Field | NodeKind::Property | NodeKind::Variable)
                && let Some(ty) = parse_type_annotation_from_decl(sig)
            {
                if matches!(sym.kind, NodeKind::Field | NodeKind::Property) {
                    hints.fields.insert(sym.name.clone(), ty.clone());
                }
                hints.declared.insert(sym.name.clone());
                hints.file_wide.insert(sym.name.clone(), ty);
            }
        }
    }
    for (field, ty) in &file.source.declared.fields {
        hints.fields.insert(field.clone(), ty.clone());
        if matches!(file.language.as_str(), "java" | "csharp") {
            hints.declared.insert(field.clone());
            hints.file_wide.entry(field.clone()).or_insert_with(|| ty.clone());
        }
    }
    // `new Set()` is the built-in one, whatever classes the rest of the workspace has.
    let is_builtin = |ty: &str| {
        is_js_ts_family(file.lang_code)
            && is_js_builtin(ty)
            && !file.nodes.iter().any(|n| n.name == ty)
            && !file.refs.iter().any(|r| r.edge_kind == EdgeKind::Imports && r.target_name == ty)
    };
    for (method, var, ty) in &file.source.declared.scoped {
        if is_builtin(ty) {
            continue;
        }
        if names_type(var, ty) {
            hints.file_wide.entry(var.clone()).or_insert_with(|| ty.clone());
        }
        hints
            .scoped
            .insert((method.clone(), var.clone()), ty.clone());
    }

    // 2. Parse constructor / factory assignments from `FileFacts.calls`
    //    e.g. `const svc = new UserService()`, `let svc = UserService::new()`, `svc := NewUserService()`
    for call in &file.file_facts.calls {
        let Some(var_name) = call.assigned_to.as_deref() else {
            continue;
        };
        if let Some(recv) = call.receiver.as_deref().filter(|r| is_pascal_type_name(r)) {
            hints
                .factories
                .insert((var_name.to_owned(), recv.to_owned()));
        }
        let is_ctor_type = |name: &str| {
            is_pascal_type_name(name)
                || (name.len() == 1 && name.chars().all(|c| c.is_ascii_uppercase()))
        };
        let inferred_type = if let Some(recv) = call.receiver.as_deref()
            && is_ctor_type(recv)
            && is_constructor_name(&call.callee)
        {
            Some(recv.to_owned())
        } else if is_ctor_type(&call.callee) {
            Some(call.callee.clone())
        } else if let Some(rest) = call.callee.strip_prefix("New")
            && is_ctor_type(rest)
        {
            Some(rest.to_owned())
        } else {
            None
        };

        if let Some(ty) = inferred_type.filter(|ty| !is_builtin(ty)) {
            if call.enclosing_symbol.as_deref().is_none_or(|enc| enc == var_name) {
                hints.declared.insert(var_name.to_owned());
            }
            if let Some(enc) = call.enclosing_symbol.as_deref() {
                hints
                    .scoped
                    .insert((enc.to_owned(), var_name.to_owned()), ty.clone());
            }
            hints.file_wide.insert(var_name.to_owned(), ty);
        }
    }
    for (var, ty) in &file.source.declared.globals {
        let ty = exported_name(&file.file_facts.import_bindings, ty);
        hints.declared.insert(var.clone());
        hints.globals.insert(var.clone());
        hints.file_wide.insert(var.clone(), ty.to_owned());
    }

    hints
}

/// Associated functions that return the type they are called on.
fn is_constructor_name(callee: &str) -> bool {
    matches!(callee, "new" | "default" | "create" | "build" | "connect" | "open" | "load")
        || ["new_", "with_", "open_", "from_", "try_new"]
            .iter()
            .any(|p| callee.starts_with(p))
}

/// Languages where a call without a receiver can reach a method of the enclosing type. JS/TS is
/// listed because the extractor reports `this.run()` without its receiver.
fn has_implicit_receiver(file: &ResolvedFileInput) -> bool {
    is_js_ts_family(file.lang_code)
        || matches!(
            file.language.as_str(),
            "java" | "csharp" | "cpp" | "kotlin" | "swift" | "ruby" | "php" | "scala" | "dart"
        )
}

/// Method of the caller's own type that a receiver-less call reaches, if the language allows it.
fn implicit_own_member(
    idx: &WorkspaceIndex<'_>,
    file: &ResolvedFileInput,
    supertypes: &HashMap<NodeId, Vec<NodeId>>,
    eref: &ExtractedRef,
    from_nid: NodeId,
) -> Option<NodeId> {
    if eref.edge_kind != EdgeKind::Calls || eref.receiver.is_some() {
        return None;
    }
    let shape = file.source.call_shapes.of(&eref.target_name, eref.line);
    if (!has_implicit_receiver(file) && shape != Some(CallShape::OnSelf))
        || shape == Some(CallShape::OnExpression)
        || (is_js_ts_family(file.lang_code) && shape == Some(CallShape::Bare))
    {
        return None;
    }
    let caller = idx.node_by_id.get(&from_nid)?;
    let own_type = find_enclosing_type_for_sym(idx, file, caller)?;
    let member = lookup_own_member(idx, own_type, &eref.target_name, from_nid).or_else(|| {
        (shape == Some(CallShape::OnSelf) || !is_js_ts_family(file.lang_code))
            .then(|| find_member_in_supertypes(idx, supertypes, own_type, &eref.target_name))
            .flatten()
    })?;
    if idx.node_by_id.get(&member)?.kind != NodeKind::Method {
        return None;
    }
    // `close()` next to a free function `close` stays undecided.
    let has_free_function = shape != Some(CallShape::OnSelf)
        && idx
        .by_file_and_name
        .get(&(file.file_id, eref.target_name.clone()))
        .is_some_and(|nids| {
            nids.iter().any(|n| {
                idx.node_by_id
                    .get(n)
                    .is_some_and(|s| s.kind == NodeKind::Function)
            })
        });
    (!has_free_function).then_some(member)
}

/// `name` is a word of the signature, and not the default value of a parameter.
fn declares_param(signature: &str, name: &str) -> bool {
    let is_word = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    signature.match_indices(name).any(|(at, _)| {
        let before = &signature[..at];
        !before.ends_with(is_word)
            && !signature[at + name.len()..].starts_with(is_word)
            && !before.trim_end().ends_with('=')
    })
}

/// Decides whether a candidate found **by name only** may receive the edge.
///
/// First the candidate must be in reach: in a package that the caller links, and not inside the
/// body of another function. Then the call site must point at it. A bare call reaches functions, a
/// call on a module reaches the functions of that module, and a call on a value reaches a method
/// only when something says that the value has the type of the method: its declared type, its name,
/// or, for a name that the standard libraries do not share, a mention of the type in the file.
struct ReceiverGate<'a> {
    idx: &'a WorkspaceIndex<'a>,
    file: &'a ResolvedFileInput,
    bindings: Option<&'a FileImportBindings>,
    type_hints: &'a FileTypeHints,
    from_nid: NodeId,
    caller_is_test: bool,
    /// `false` for type edges, whose target is a type name and not a member.
    active: bool,
    eref: &'a ExtractedRef,
    /// The name alone says nothing: every standard library has one.
    is_common: bool,
    receiver: Option<&'a str>,
    /// The receiver comes from a package outside the repository.
    is_external: bool,
    known_type: Option<&'a str>,
    /// `false` when `known_type` belongs to a field, and the receiver is a plain variable that
    /// only has the same name.
    is_type_certain: bool,
    own_type_name: Option<&'a str>,
    implicit_receiver: bool,
    /// How the call is written.
    shape: Option<CallShape>,
    /// The name is read as a value, and the caller has a parameter of that name.
    is_param: bool,
}

impl<'a> ReceiverGate<'a> {
    fn new(
        idx: &'a WorkspaceIndex<'a>,
        file: &'a ResolvedFileInput,
        bindings: Option<&'a FileImportBindings>,
        type_hints: &'a FileTypeHints,
        eref: &'a ExtractedRef,
        from_nid: NodeId,
    ) -> Self {
        let active = matches!(eref.edge_kind, EdgeKind::Calls | EdgeKind::References);
        let shape = active
            .then(|| file.source.call_shapes.of(&eref.target_name, eref.line))
            .flatten();
        let caller = idx.node_by_id.get(&from_nid).copied();
        let receiver = eref.receiver.as_deref();
        let known_type = receiver
            .filter(|_| active)
            .and_then(|r| type_hints.likely_type(caller.map(|c| c.name.as_str()), r));
        Self {
            idx,
            file,
            bindings,
            type_hints,
            from_nid,
            caller_is_test: file.is_test_file || caller.is_some_and(|c| c.is_test),
            active,
            eref,
            is_common: is_common_method_name(&eref.target_name),
            receiver,
            is_external: known_type.is_none()
                && receiver.is_some_and(|r| {
                    let is_crate_path = || {
                        file.language == "rust"
                            && !matches!(shape, Some(CallShape::OnExpression | CallShape::OnSelf))
                            && r.split("::").next().is_some_and(|head| {
                                idx.links.is_external_crate(file.pkg_id, head)
                                    && !idx.pkg_by_name.contains_key(head)
                            })
                    };
                    bindings.is_some_and(|b| b.is_external(r)) || is_crate_path()
                }),
            known_type,
            is_type_certain: receiver.is_some_and(|r| {
                r.contains('.')
                    || has_implicit_receiver(file)
                    || (type_hints.globals.contains(r)
                        && !caller
                            .and_then(|c| c.signature.as_deref())
                            .is_some_and(|sig| declares_param(sig, r)))
                    || caller.is_some_and(|c| {
                        type_hints.scoped.contains_key(&(c.name.clone(), r.to_owned()))
                    })
            }),
            own_type_name: caller
                .and_then(|c| owner_name_from_qname(&c.qualified_name, &c.name)),
            implicit_receiver: has_implicit_receiver(file),
            shape,
            is_param: eref.edge_kind == EdgeKind::References
                && receiver.is_none()
                && caller
                    .and_then(|c| c.signature.as_deref())
                    .is_some_and(|sig| declares_param(sig, &eref.target_name)),
        }
    }

    /// Rust writes `value.name()` and `path::name()` apart; elsewhere both use a dot.
    fn is_rust_value(&self) -> bool {
        self.file.language == "rust"
            && matches!(self.shape, Some(CallShape::OnExpression | CallShape::OnSelf))
    }

    /// The caller's code can name `cand` at all.
    fn is_reachable(&self, cand: &AllocatedSymbol) -> bool {
        !self.is_external
            && !self.idx.is_foreign_local(cand.nid, self.from_nid)
            && self.idx.can_link(self.file, self.bindings, cand, self.caller_is_test)
    }

    fn admits(&self, cand: &AllocatedSymbol) -> bool {
        if !self.is_reachable(cand) {
            return false;
        }
        if !self.active {
            return is_type_target(self.idx, self.file, self.bindings, self.eref, cand.nid);
        }
        let owner = owner_name_from_qname(&cand.qualified_name, &cand.name);
        match self.receiver {
            None => self.admits_bare(cand, owner),
            Some(recv) => self.admits_on(recv, cand, owner),
        }
    }

    fn admits_bare(&self, cand: &AllocatedSymbol, owner: Option<&str>) -> bool {
        if self.is_param
            && matches!(cand.kind, NodeKind::Function | NodeKind::Variable | NodeKind::Constant)
        {
            return false;
        }
        if self.shape == Some(CallShape::OnExpression) {
            return cand.kind == NodeKind::Method
                && (self.is_on_new(owner) || self.has_weak_evidence(cand, owner));
        }
        if cand.kind != NodeKind::Method {
            // A Rust variant needs its enum in front, or an import of it.
            let is_loose_variant = self.file.language == "rust"
                && cand.kind == NodeKind::EnumMember
                && !self.has_weak_evidence(cand, owner);
            return !is_loose_variant && self.is_in_reach(cand);
        }
        let on_self = self.implicit_receiver || self.shape == Some(CallShape::OnSelf);
        let is_own_type = owner.is_some() && owner == self.own_type_name;
        // Ruby, Java and others also reach inherited and mixed-in methods this way.
        let can_inherit =
            self.implicit_receiver && !is_js_ts_family(self.file.lang_code) && !self.is_common;
        // The scan found no call of that form, for example `[self countWith:3]`.
        let is_unread = self.shape.is_none() && (is_own_type || self.has_weak_evidence(cand, owner));
        (on_self && is_own_type) || can_inherit || is_unread || self.is_nested_in_caller(cand)
    }

    /// The call is `Owner::new(..).name()`.
    fn is_on_new(&self, owner: Option<&str>) -> bool {
        let shapes = &self.file.source.call_shapes;
        owner.is_some_and(|o| shapes.is_on_new(&self.eref.target_name, self.eref.line, o))
    }

    /// A function inside the body of a method is stored as a member of the same type.
    fn is_nested_in_caller(&self, cand: &AllocatedSymbol) -> bool {
        self.idx.node_by_id.get(&self.from_nid).is_some_and(|caller| {
            caller.file_id == cand.file_id
                && matches!(caller.kind, NodeKind::Function | NodeKind::Method)
                && caller.start_line <= cand.start_line
                && cand.end_line <= caller.end_line
        })
    }

    fn admits_on(&self, recv: &str, cand: &AllocatedSymbol, owner: Option<&str>) -> bool {
        let is_method = cand.kind == NodeKind::Method;
        if is_own_type_receiver(recv) {
            let is_own_type = owner.is_some() && owner == self.own_type_name;
            return match cand.kind {
                NodeKind::Method => is_own_type || self.has_weak_evidence(cand, owner),
                NodeKind::Function | NodeKind::Component => is_own_type,
                _ => true,
            };
        }
        if let Some(ty) = self.known_type
            && !is_transparent_type(ty)
            && (self.is_type_certain || owner == Some(ty))
        {
            return owner == Some(ty)
                || (is_method
                    && owner.is_some_and(|o| self.is_abstract(cand, o))
                    && self.has_weak_evidence(cand, owner));
        }
        if is_method && self.is_on_new(owner) {
            return true;
        }
        let Some(tail) = receiver_tail(recv) else {
            return is_method && self.has_weak_evidence(cand, owner);
        };
        let names_owner = owner.is_some_and(|o| {
            names_type(tail, o)
                || (may_name_type(tail, o) && (!self.is_common || self.uses_type(o)))
                || (is_initials_of(tail, o)
                    && if self.is_common {
                        self.type_hints
                            .factories
                            .contains(&(tail.to_owned(), o.to_owned()))
                    } else {
                        self.type_hints.mentions.contains(o)
                    })
        });
        if names_owner {
            return true;
        }
        if is_method {
            return self.has_weak_evidence(cand, owner);
        }
        !self.is_rust_value() && (self.is_module_of(recv, cand) || self.is_container(tail, cand))
    }

    /// The type that owns `cand` is defined in the caller's file or named there.
    fn has_weak_evidence(&self, cand: &AllocatedSymbol, owner: Option<&str>) -> bool {
        if self.is_common {
            return false;
        }
        cand.file_id == self.file.file_id || owner.is_some_and(|o| self.uses_type(o))
    }

    /// The caller's file defines the type `name`, or names it as a type of the repository.
    fn uses_type(&self, name: &str) -> bool {
        let is_external = self.bindings.is_some_and(|b| b.external.contains(name));
        let is_mentioned = self.type_hints.mentions.contains(name)
            && (self.file.language != "rust" || self.is_used_in_rust(name));
        !is_external
            && (is_mentioned
                || self.bindings.is_some_and(|b| b.named_bindings.contains_key(name))
                || self.defines_type(name))
    }

    fn defines_type(&self, name: &str) -> bool {
        self.idx.by_file_and_name.get(&(self.file.file_id, name.to_owned())).is_some_and(|nids| {
            nids.iter()
                .any(|n| self.idx.node_by_id.get(n).is_some_and(|s| is_type_node_kind(s.kind)))
        })
    }

    /// `owner` is a trait or an interface: a value of another type can have its methods.
    fn is_abstract(&self, cand: &AllocatedSymbol, owner: &str) -> bool {
        self.idx
            .by_pkg_and_name
            .get(&(cand.pkg_id, owner.to_owned()))
            .is_some_and(|nids| nids.iter().any(|&n| is_abstract_interface_kind(self.idx, n)))
    }

    /// `recv` is a path to a module of the repository, and `cand` can be one of its items. A module
    /// can pass on the items of another one, so only a distinctive name is enough by itself.
    fn is_module_of(&self, recv: &str, cand: &AllocatedSymbol) -> bool {
        let head = recv.split(['.', ':']).next().unwrap_or(recv);
        if self.file.language == "rust" {
            if matches!(head, "crate" | "super" | "self") {
                return !self.is_common && cand.pkg_id == self.file.pkg_id;
            }
            if let Some(&pkg) = self.idx.pkg_by_name.get(head) {
                return !self.is_common
                    && self.idx.links.can_link(pkg, cand.pkg_id, cand.lang_code, false);
            }
        }
        let Some(files) = self
            .bindings
            .and_then(|b| b.namespace_bindings.get(recv).or_else(|| b.namespace_bindings.get(head)))
        else {
            return false;
        };
        files.contains(&cand.file_id) || !self.is_common
    }

    /// A free function of another file needs an import, which Pass 1 has looked at already. Go
    /// functions reach their own directory instead.
    fn is_in_reach(&self, cand: &AllocatedSymbol) -> bool {
        let file = self.file;
        if file.language == "go" {
            return self
                .idx
                .path_by_file
                .get(&cand.file_id)
                .is_some_and(|p| parent_posix_dir(p) == parent_posix_dir(&file.rel_path));
        }
        if cand.file_id == file.file_id {
            return true;
        }
        if file.language == "rust" {
            // The extractor drops the path of `pano_core::NodeKind`, so a type stays possible
            // without a `use`, unless its name already means a type of the standard library.
            return self.is_used_in_rust(&cand.name)
                || (is_type_node_kind(cand.kind) && !is_rust_std_type(&cand.name));
        }
        let is_js = is_js_ts_family(file.lang_code);
        if !is_js && file.language != "python" {
            return true;
        }
        // An import of the name whose path could not be followed.
        if self.type_hints.imports.contains(&cand.name) {
            return !self.bindings.is_some_and(|b| b.external.contains(&cand.name));
        }
        // Classic scripts share one global scope, and some build tools import by name.
        is_js
            && !self.is_common
            && ((self.type_hints.imports.is_empty() && !cand.is_exported)
                || self.idx.auto_import_pkgs.contains(&file.pkg_id))
    }

    /// A `use` can bring `name` into the file: one that states it, or a glob. The `use super::*` of
    /// an inline test module only repeats the names of its own file.
    fn is_used_in_rust(&self, name: &str) -> bool {
        let file = self.file;
        let facts = &file.file_facts;
        let is_test_module = || {
            file.is_test_file
                || matches!(file.rel_path.rsplit('/').next(), Some("tests.rs" | "test.rs"))
        };
        facts.import_bindings.iter().any(|b| b.local == name)
            || facts.imports.iter().any(|i| {
                let path = i.module_path.trim_start_matches("::");
                let head = path.split("::").next().unwrap_or("");
                let is_external = self.idx.links.is_external_crate(file.pkg_id, head)
                    && !self.idx.pkg_by_name.contains_key(head);
                path.contains('*') && !is_external && (path != "super::*" || is_test_module())
            })
    }

    /// `api.get()` where `get` is a member of the object literal or module called `api`.
    fn is_container(&self, name: &str, cand: &AllocatedSymbol) -> bool {
        if cand.kind == NodeKind::Method {
            return false;
        }
        let in_object = self
            .idx
            .by_file_and_name
            .get(&(cand.file_id, name.to_owned()))
            .is_some_and(|nids| {
                nids.iter().any(|n| {
                    *n != cand.nid
                        && self.idx.node_by_id.get(n).is_some_and(|s| {
                            matches!(s.kind, NodeKind::Constant | NodeKind::Variable)
                                && s.start_line <= cand.start_line
                                && cand.end_line <= s.end_line
                        })
                })
            });
        in_object
            || self
                .idx
                .path_by_file
                .get(&cand.file_id)
                .is_some_and(|p| path_container_names(p).any(|c| c == name))
    }
}

/// Types and traits that Rust code uses without a path, or that nearly every file imports from
/// `std`.
fn is_rust_std_type(name: &str) -> bool {
    matches!(
        name,
        "Arc" | "AsRef" | "BTreeMap" | "BTreeSet" | "Box" | "Clone" | "Copy" | "Cow" | "Debug"
            | "Default" | "Display" | "Drop" | "Duration" | "Eq" | "Error" | "Fn" | "FnMut"
            | "FnOnce" | "From" | "Hash" | "HashMap" | "HashSet" | "Instant" | "Into"
            | "IntoIterator" | "Item" | "Iterator" | "Mutex" | "Option" | "Ord" | "PartialEq"
            | "PartialOrd" | "Path" | "PathBuf" | "Rc" | "Result" | "Send" | "Sized" | "String"
            | "Sync" | "ToString" | "TryFrom" | "TryInto" | "Vec"
    )
}

/// A declared type that says nothing about the methods of the value: a smart pointer hands on
/// those of its content, and a type parameter those of its bounds.
fn is_transparent_type(ty: &str) -> bool {
    ty.len() == 1
        || matches!(
            ty,
            "Arc" | "Box" | "Cow" | "MutexGuard" | "Pin" | "Rc" | "Ref" | "RefMut" | "RwLockReadGuard"
                | "RwLockWriteGuard" | "Self" | "Any" | "Optional" | "any" | "dyn" | "impl" | "object"
                | "unknown"
        )
}

/// What a use of a name that no local declaration hides refers to.
enum ValueTarget {
    /// The variable, and the pass that found it.
    Variable(NodeId, u8),
    /// Nothing has that name yet, so a later change can define it.
    Missing,
    /// A function, a type, or something outside the repository.
    NoVariable,
}

/// Map exported/module variables & constants (`export const api = new Api()`) to their inferred
/// class/struct/interface `NodeId`s so cross-file member calls and value reads resolve inherited
/// methods cleanly.
fn build_var_type_nids(
    idx: &WorkspaceIndex<'_>,
    files: &[ResolvedFileInput],
    import_table: &HashMap<FileId, FileImportBindings>,
    all_type_hints: &HashMap<FileId, FileTypeHints>,
) -> HashMap<NodeId, Vec<NodeId>> {
    let mut out: HashMap<NodeId, Vec<NodeId>> = HashMap::new();
    for file in files {
        let Some(hints) = all_type_hints.get(&file.file_id) else {
            continue;
        };
        let bindings = import_table.get(&file.file_id);
        for sym in &file.nodes {
            if !matches!(
                sym.kind,
                NodeKind::Variable | NodeKind::Constant | NodeKind::Property | NodeKind::Field
            ) {
                continue;
            }
            let mut type_names: Vec<String> = Vec::new();
            if let Some(t) = hints.file_wide.get(&sym.name) {
                type_names.push(t.clone());
            }
            if let Some(t) = hints.fields.get(&sym.name)
                && !type_names.iter().any(|x| x == t)
            {
                type_names.push(t.clone());
            }
            for eref in &file.refs {
                if !matches!(eref.edge_kind, EdgeKind::Instantiates | EdgeKind::TypeOf) {
                    continue;
                }
                let matches_sym = eref.from_key == sym.qualified_name
                    || eref.from_key == sym.name
                    || (eref.line >= sym.start_line && eref.line <= sym.end_line);
                if matches_sym && !type_names.iter().any(|x| x == &eref.target_name) {
                    type_names.push(eref.target_name.clone());
                }
            }
            if type_names.is_empty() {
                continue;
            }
            let mut nids: Vec<NodeId> = Vec::new();
            for raw_ty in &type_names {
                let clean_ty = raw_ty
                    .split(['<', '|', '&', '[', ' '])
                    .next()
                    .unwrap_or(raw_ty)
                    .trim();
                if clean_ty.is_empty() {
                    continue;
                }
                let mut resolved: Vec<NodeId> = Vec::new();
                if let Some(same) = idx.by_file_and_name.get(&(file.file_id, clean_ty.to_owned())) {
                    resolved.extend(same.iter().copied().filter(|n| {
                        idx.node_by_id
                            .get(n)
                            .is_some_and(|s| is_type_node_kind(s.kind))
                    }));
                }
                if resolved.is_empty()
                    && let Some(bound) =
                        bindings.and_then(|b| b.lookup_named_at(clean_ty, sym.start_line))
                {
                    resolved.extend(bound.iter().copied().filter(|n| {
                        idx.node_by_id
                            .get(n)
                            .is_some_and(|s| is_type_node_kind(s.kind))
                    }));
                }
                if resolved.is_empty()
                    && let Some(pkg_cands) =
                        idx.by_pkg_and_name.get(&(file.pkg_id, clean_ty.to_owned()))
                {
                    resolved.extend(pkg_cands.iter().copied().filter(|n| {
                        idx.node_by_id
                            .get(n)
                            .is_some_and(|s| is_type_node_kind(s.kind))
                    }));
                }
                for n in resolved {
                    if !nids.contains(&n) {
                        nids.push(n);
                    }
                }
            }
            if !nids.is_empty() {
                out.insert(sym.nid, nids);
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn resolve_value_read(
    idx: &WorkspaceIndex<'_>,
    file: &ResolvedFileInput,
    bindings: Option<&FileImportBindings>,
    export_graph: &ModuleExportGraph,
    supertypes: &HashMap<NodeId, Vec<NodeId>>,
    type_hints: &FileTypeHints,
    var_type_nids: &HashMap<NodeId, Vec<NodeId>>,
    read: &ValueRead,
    from_nid: NodeId,
    caller_is_test: bool,
) -> ValueTarget {
    let is_visible = |nid: NodeId| {
        nid != from_nid
            && (caller_is_test || idx.node_by_id.get(&nid).is_some_and(|s| !s.is_test))
    };
    let is_variable = |nid: NodeId| {
        is_visible(nid)
            && (idx.module_variables.contains(&nid)
                || idx
                    .node_by_id
                    .get(&nid)
                    .is_some_and(|s| matches!(s.kind, NodeKind::Enum | NodeKind::Class)))
    };
    let is_member_value = |nid: NodeId| {
        is_visible(nid)
            && idx.node_by_id.get(&nid).is_some_and(|s| {
                matches!(
                    s.kind,
                    NodeKind::EnumMember
                        | NodeKind::Property
                        | NodeKind::Constant
                        | NodeKind::Variable
                        | NodeKind::Field
                )
            })
    };
    let is_any_type_member = |nid: NodeId| {
        is_visible(nid)
            && idx.node_by_id.get(&nid).is_some_and(|s| {
                matches!(
                    s.kind,
                    NodeKind::Method
                        | NodeKind::Function
                        | NodeKind::EnumMember
                        | NodeKind::Property
                        | NodeKind::Constant
                        | NodeKind::Variable
                        | NodeKind::Field
                )
            })
    };
    let lookup_type_member = |owner_nid: NodeId, member_name: &str, allow_methods: bool| -> Option<NodeId> {
        let mut queue = VecDeque::new();
        let mut visited = HashSet::new();
        queue.push_back(owner_nid);
        visited.insert(owner_nid);
        while let Some(cur_owner) = queue.pop_front() {
            if let Some(nids) = idx
                .members_by_owner
                .get(&cur_owner)
                .and_then(|m| m.get(member_name))
                && let Some(found) = nids
                    .iter()
                    .copied()
                    .filter(|&n| {
                        if allow_methods {
                            is_any_type_member(n)
                        } else {
                            is_member_value(n)
                        }
                    })
                    .min()
            {
                return Some(found);
            }
            if let Some(owner_sym) = idx.node_by_id.get(&cur_owner)
                && let Some(found) = idx
                    .members_by_owner_name
                    .get(&owner_sym.name)
                    .and_then(|m| m.get(member_name))
                    .and_then(|nids| {
                        nids.iter()
                            .copied()
                            .filter(|&n| {
                                let ok = if allow_methods {
                                    is_any_type_member(n)
                                } else {
                                    is_member_value(n)
                                };
                                ok && idx
                                    .node_by_id
                                    .get(&n)
                                    .is_some_and(|s| s.file_id == owner_sym.file_id)
                            })
                            .min()
                    })
            {
                return Some(found);
            }
            if allow_methods && let Some(supers) = supertypes.get(&cur_owner) {
                for &sup in supers {
                    if visited.insert(sup) {
                        queue.push_back(sup);
                    }
                }
            }
        }
        None
    };
    let named = |fid: FileId| {
        idx.by_file_and_name
            .get(&(fid, read.name.clone()))
            .into_iter()
            .flatten()
            .copied()
            .filter(|n| idx.node_by_id.get(n).is_some_and(|s| s.kind != NodeKind::Import))
    };
    let pick = |fids: &[FileId]| {
        let found: Vec<NodeId> = fids.iter().flat_map(|&f| named(f)).collect();
        (found.iter().copied().filter(|&n| is_variable(n)).min(), found.is_empty())
    };

    if let Some(recv) = read.receiver.as_deref() {
        // 1. Same-file `Enum.Member` or `Class.Attr` (e.g. TS `Color.Red`, Python `Kind.A`).
        if let Some(same_file_owners) = idx.by_file_and_name.get(&(file.file_id, recv.to_owned())) {
            for &owner_nid in same_file_owners {
                if idx
                    .node_by_id
                    .get(&owner_nid)
                    .is_some_and(|s| matches!(s.kind, NodeKind::Enum | NodeKind::Class))
                {
                    return lookup_type_member(owner_nid, &read.name, true)
                        .map_or(ValueTarget::NoVariable, |n| ValueTarget::Variable(n, 3));
                }
            }
        }
        // 2. Imported `Enum.Member` or `Class.Attr` via named import (`import { Color }`, `from m import Kind`).
        let recv_exported = exported_name(&file.file_facts.import_bindings, recv);
        if let Some(bound_owners) = bindings.and_then(|b| {
            b.named_bindings
                .get(recv)
                .or_else(|| b.named_bindings.get(recv_exported))
        }) {
            for &owner_nid in bound_owners {
                if idx
                    .node_by_id
                    .get(&owner_nid)
                    .is_some_and(|s| matches!(s.kind, NodeKind::Enum | NodeKind::Class))
                {
                    return lookup_type_member(owner_nid, &read.name, true)
                        .map_or(ValueTarget::NoVariable, |n| ValueTarget::Variable(n, 1));
                }
            }
        }
        // 3. Qualified module + Enum/Class member (`m.Kind.A` -> namespace `m`, owner `Kind`, member `A`).
        if let Some((ns_part, owner_name)) = recv.rsplit_once('.')
            && let Some(ns_files) = bindings.and_then(|b| {
                let tail = ns_part.rsplit('.').next().unwrap_or(ns_part);
                b.lookup_namespace_at_pos(ns_part, read.line, Some(read.col))
                    .or_else(|| b.lookup_namespace_at_pos(tail, read.line, Some(read.col)))
            })
        {
            for &fid in ns_files {
                if let Some(owners) = idx.by_file_and_name.get(&(fid, owner_name.to_owned())) {
                    for &owner_nid in owners {
                        if idx
                            .node_by_id
                            .get(&owner_nid)
                            .is_some_and(|s| matches!(s.kind, NodeKind::Enum | NodeKind::Class))
                        {
                            return lookup_type_member(owner_nid, &read.name, true)
                                .map_or(ValueTarget::NoVariable, |n| ValueTarget::Variable(n, 1));
                        }
                    }
                }
            }
        }
        // 4. Module namespace member value read (`import * as h; h.save`, `<h.Foo />`,
        //    `import('./Chart').then((m) => m.Chart)`, `const m = await import('./Chart'); m.Chart`,
        //    `m['foo']()`).
        let tail = recv.rsplit('.').next().unwrap_or(recv);
        if let Some(files) = bindings.and_then(|b| {
            b.lookup_namespace_at_pos(recv, read.line, Some(read.col))
                .or_else(|| b.lookup_namespace_at_pos(tail, read.line, Some(read.col)))
        }) {
            let mut cands = export_graph.lookup(idx, files, &read.name);
            if cands.is_empty() {
                cands = files.iter().flat_map(|&f| named(f)).collect();
            }
            let visible: Vec<NodeId> = cands
                .into_iter()
                .filter(|&n| {
                    is_visible(n)
                        && idx.node_by_id.get(&n).is_some_and(|s| {
                            !matches!(s.kind, NodeKind::File | NodeKind::Import | NodeKind::Export)
                        })
                })
                .collect();
            if let Some(best) =
                pick_best_candidate(idx, &visible, EdgeKind::References, file.lang_code, from_nid)
            {
                return ValueTarget::Variable(best, 1);
            }
            return if files.iter().flat_map(|&f| named(f)).next().is_none() {
                ValueTarget::Missing
            } else {
                ValueTarget::NoVariable
            };
        }
        // 5. Typed instance, destructured typed parameter (`__type:Impl`), or `this`
        //    method/property passed as a value (`xs.map(obj.method)`, `onClick={this.handleClick}`).
        let caller_scope = idx.node_by_id.get(&from_nid).map(|s| s.name.as_str());
        let mut owner_nids: Vec<NodeId> = Vec::new();
        if let Some(ty_name) = recv.strip_prefix("__type:") {
            if let Some(owner_nid) = resolve_type_name(idx, file, bindings, ty_name, None) {
                owner_nids.push(owner_nid);
            }
        } else if recv == "this" || recv == "self" {
            if let Some(caller_sym) = idx.node_by_id.get(&from_nid)
                && let Some(owner_name) =
                    owner_name_from_qname(&caller_sym.qualified_name, &caller_sym.name)
                && let Some(same) = idx.by_file_and_name.get(&(file.file_id, owner_name.to_owned()))
            {
                owner_nids.extend(same.iter().copied().filter(|n| {
                    idx.node_by_id
                        .get(n)
                        .is_some_and(|s| is_type_node_kind(s.kind))
                }));
            }
        } else if let Some(hint_ty) = type_hints
            .certain_type(caller_scope, recv)
            .or_else(|| type_hints.likely_type(caller_scope, recv))
        {
            let clean_ty = hint_ty
                .split(['<', '|', '&', '[', ' '])
                .next()
                .unwrap_or(hint_ty)
                .trim();
            if !clean_ty.is_empty() {
                if let Some(same) = idx.by_file_and_name.get(&(file.file_id, clean_ty.to_owned())) {
                    owner_nids.extend(same.iter().copied().filter(|n| {
                        idx.node_by_id
                            .get(n)
                            .is_some_and(|s| is_type_node_kind(s.kind))
                    }));
                }
                if owner_nids.is_empty()
                    && let Some(bound) =
                        bindings.and_then(|b| b.lookup_named_at_pos(clean_ty, read.line, Some(read.col)))
                {
                    owner_nids.extend(bound.iter().copied().filter(|n| {
                        idx.node_by_id
                            .get(n)
                            .is_some_and(|s| is_type_node_kind(s.kind))
                    }));
                }
                if owner_nids.is_empty()
                    && let Some(pkg_cands) =
                        idx.by_pkg_and_name.get(&(file.pkg_id, clean_ty.to_owned()))
                {
                    owner_nids.extend(pkg_cands.iter().copied().filter(|n| {
                        idx.node_by_id
                            .get(n)
                            .is_some_and(|s| is_type_node_kind(s.kind))
                    }));
                }
            }
        } else if let Some(bound) =
            bindings.and_then(|b| b.lookup_named_at_pos(recv, read.line, Some(read.col)))
        {
            for &bnid in bound {
                if let Some(types) = var_type_nids.get(&bnid) {
                    owner_nids.extend(types.iter().copied());
                }
            }
        }
        for owner_nid in owner_nids {
            if let Some(member_nid) = lookup_type_member(owner_nid, &read.name, true) {
                return ValueTarget::Variable(member_nid, 2);
            }
        }
        return ValueTarget::NoVariable;
    }

    if let (Some(n), _) = pick(&[file.file_id]) {
        return ValueTarget::Variable(n, 3);
    }
    let exported = exported_name(&file.file_facts.import_bindings, &read.name);
    if let Some(bound) = bindings.and_then(|b| {
        b.lookup_named_at_pos(&read.name, read.line, Some(read.col))
            .or_else(|| b.lookup_named_at_pos(exported, read.line, Some(read.col)))
    }) {
        return bound
            .iter()
            .copied()
            .find(|&n| is_variable(n))
            .map_or(ValueTarget::NoVariable, |n| ValueTarget::Variable(n, 1));
    }
    if bindings.is_some_and(|b| b.is_missing_named_at_pos(&read.name, read.line, Some(read.col))) {
        return ValueTarget::Missing;
    }
    if file.language == "go" {
        // All files of a directory share their package-level names.
        let own_dir = Some(parent_posix_dir(&file.rel_path));
        let siblings: Vec<FileId> = idx
            .global_by_name
            .get(&read.name)
            .into_iter()
            .flatten()
            .filter_map(|n| idx.node_by_id.get(n))
            .filter(|s| s.lang_code == file.lang_code)
            .map(|s| s.file_id)
            .filter(|f| idx.path_by_file.get(f).map(|p| parent_posix_dir(p)) == own_dir)
            .collect();
        let is_import = file.file_facts.imports.iter().any(|i| {
            i.alias.as_deref() == Some(read.name.as_str())
                || go_package_name(i.module_path.trim_matches('"')) == Some(read.name.as_str())
        });
        return match pick(&siblings) {
            (Some(n), _) => ValueTarget::Variable(n, 3),
            (None, true) if !is_import => ValueTarget::Missing,
            _ => ValueTarget::NoVariable,
        };
    }
    let has_wildcard =
        file.file_facts.imports.iter().any(|i| i.imported_names.iter().any(|n| n == "*"));
    if has_wildcard { ValueTarget::Missing } else { ValueTarget::NoVariable }
}

/// Module-level variable of the same file at the head of the receiver of `eref`, for languages
/// without [`ValueRead`]s.
fn receiver_variable(
    idx: &WorkspaceIndex<'_>,
    file: &ResolvedFileInput,
    type_hints: &FileTypeHints,
    eref: &ExtractedRef,
    from_nid: NodeId,
) -> Option<NodeId> {
    if is_js_ts_family(file.lang_code)
        || matches!(file.language.as_str(), "python" | "go")
        || !matches!(eref.edge_kind, EdgeKind::Calls | EdgeKind::References)
    {
        return None;
    }
    let head = eref.receiver.as_deref()?.split(['.', ':', '-', '(', '[']).next()?;
    let var = idx
        .by_file_and_name
        .get(&(file.file_id, head.to_owned()))?
        .iter()
        .copied()
        .filter(|n| *n != from_nid && idx.module_variables.contains(n))
        .min()?;
    let caller = idx.node_by_id.get(&from_nid)?;
    let is_param = caller.signature.as_deref().is_some_and(|sig| {
        sig.split(|c: char| !c.is_alphanumeric() && c != '_').any(|word| word == head)
    });
    let is_local = type_hints.scoped.contains_key(&(caller.name.clone(), head.to_owned()));
    let is_reported = file.refs.iter().any(|r| {
        r.edge_kind == EdgeKind::References
            && r.receiver.is_none()
            && r.target_name == head
            && r.from_key == eref.from_key
    });
    (!is_param && !is_local && !is_reported).then_some(var)
}

pub(crate) fn resolve_pass2(
    idx: &WorkspaceIndex<'_>,
    file: &ResolvedFileInput,
    bindings: Option<&FileImportBindings>,
    supertypes: &HashMap<NodeId, Vec<NodeId>>,
    type_hints: &FileTypeHints,
    eref: &ExtractedRef,
    from_nid: NodeId,
) -> Option<(NodeId, u8, EdgeFlags)> {
    // 2a. Explicit `Extends` / `Implements` / `Instantiates` / `TypeOf` / `Returns`
    if matches!(
        eref.edge_kind,
        EdgeKind::Extends
            | EdgeKind::Implements
            | EdgeKind::Instantiates
            | EdgeKind::TypeOf
            | EdgeKind::Returns
    ) && let Some(target_nid) = resolve_type_name(
        idx,
        file,
        bindings,
        &eref.target_name,
        eref.receiver.as_deref(),
    ) && target_nid != from_nid
        && is_type_target(idx, file, bindings, eref, target_nid)
    {
        let conf = if matches!(eref.edge_kind, EdgeKind::Extends | EdgeKind::Implements) {
            95
        } else {
            92
        };
        return Some((target_nid, conf, EdgeFlags::NONE));
    }

    if let Some(member) = implicit_own_member(idx, file, supertypes, eref, from_nid) {
        return Some((member, 92, EdgeFlags::NONE));
    }

    let recv = eref.receiver.as_deref()?;
    let caller_sym = idx.node_by_id.get(&from_nid).copied();
    let gate = ReceiverGate::new(idx, file, bindings, type_hints, eref, from_nid);
    if gate.is_external {
        return None;
    }

    // 2b. `this` / `self` / `Self` / `super` / `base` / `cls`
    if matches!(recv, "this" | "self" | "Self" | "cls" | "super" | "base")
        && let Some(sym) = caller_sym
        && let Some(enclosing_type) = find_enclosing_type_for_sym(idx, file, sym)
    {
        if matches!(recv, "super" | "base") {
            if let Some(member) =
                find_member_in_supertypes(idx, supertypes, enclosing_type, &eref.target_name)
            {
                return Some((member, 95, EdgeFlags::NONE));
            }
        } else {
            if let Some(member) =
                lookup_own_member(idx, enclosing_type, &eref.target_name, from_nid)
                && (member != from_nid || eref.edge_kind == EdgeKind::Calls)
            {
                return Some((member, 95, EdgeFlags::NONE));
            }
            if let Some(member) =
                find_member_in_supertypes(idx, supertypes, enclosing_type, &eref.target_name)
            {
                return Some((member, 92, EdgeFlags::NONE));
            }
        }
    }

    // 2b'. The `impl` block sits in another file than the type it extends.
    if is_own_type_receiver(recv)
        && let Some(sym) = caller_sym
        && let Some(owner) = owner_name_from_qname(&sym.qualified_name, &sym.name)
        && let Some(nids) = idx
            .members_by_owner_name
            .get(owner)
            .and_then(|m| m.get(&eref.target_name))
    {
        let same_pkg: Vec<NodeId> = nids
            .iter()
            .copied()
            .filter(|n| {
                idx.node_by_id
                    .get(n)
                    .is_some_and(|s| s.pkg_id == file.pkg_id && s.lang_code == file.lang_code)
            })
            .collect();
        let in_file = same_pkg.iter().copied().find(|n| {
            idx.node_by_id
                .get(n)
                .is_some_and(|s| s.file_id == file.file_id)
        });
        let in_own_type = || {
            let namesakes: Vec<&AllocatedSymbol> = idx
                .by_pkg_and_name
                .get(&(file.pkg_id, owner.to_owned()))?
                .iter()
                .filter_map(|n| idx.node_by_id.get(n).copied())
                .filter(|s| is_type_node_kind(s.kind) && s.lang_code == file.lang_code)
                .collect();
            match nearest_types(&namesakes, file.file_id, &idx.path_by_file)[..] {
                [own] => lookup_own_member(idx, own, &eref.target_name, from_nid),
                _ => None,
            }
        };
        if let Some(member) =
            in_file.or((same_pkg.len() == 1).then(|| same_pkg[0])).or_else(in_own_type)
        {
            return Some((member, 92, EdgeFlags::NONE));
        }
    }

    // 2c. Chained field receiver (`this.repo.save()` -> recv == "this.repo") and call-result
    //     receiver (`mk().other()` -> recv == "mk()").
    let clean_recv = recv
        .strip_prefix("this.")
        .or_else(|| recv.strip_prefix("self."))
        .unwrap_or(recv);

    if let Some(ctor_or_fn) = extract_inline_ctor_type_name(recv) {
        // 1. Direct inline constructor call (`Leaf().stop()`, `new Leaf().stop()`, `(new Leaf()).stop()`).
        let (ctor_ns, ctor_leaf) = match ctor_or_fn.rsplit_once(['.', ':']) {
            Some((ns, leaf)) if !ns.is_empty() && !leaf.is_empty() => (Some(ns.trim_end_matches(':')), leaf),
            _ => (None, ctor_or_fn),
        };
        if let Some(type_nid) = resolve_type_name(idx, file, bindings, ctor_leaf, ctor_ns) {
            let dyn_flag = if is_abstract_interface_kind(idx, type_nid) {
                EdgeFlags::DYNAMIC
            } else {
                EdgeFlags::NONE
            };
            if let Some(member) = lookup_member_direct(idx, type_nid, &eref.target_name) {
                return Some((member, 93, dyn_flag));
            }
            if let Some(member) =
                find_member_in_supertypes(idx, supertypes, type_nid, &eref.target_name)
            {
                return Some((member, 90, dyn_flag));
            }
        }

        // 2. Call-result receiver (`mk().other()`) via function/method return type or type symbol.
        let mut fn_cands: Vec<NodeId> = Vec::new();
        if let Some(nids) = idx.by_file_and_name.get(&(file.file_id, ctor_leaf.to_owned())) {
            fn_cands.extend(nids.iter().copied());
        }
        if fn_cands.is_empty()
            && let Some(bound) = bindings.and_then(|b| b.lookup_named_at(ctor_leaf, eref.line))
        {
            fn_cands.extend(bound.iter().copied());
        }
        if fn_cands.is_empty()
            && let Some(nids) = idx.by_pkg_and_name.get(&(file.pkg_id, ctor_leaf.to_owned()))
        {
            fn_cands.extend(nids.iter().copied());
        }
        for fn_nid in fn_cands {
            if let Some(fn_sym) = idx.node_by_id.get(&fn_nid) {
                if is_type_node_kind(fn_sym.kind) {
                    let dyn_flag = if is_abstract_interface_kind(idx, fn_nid) {
                        EdgeFlags::DYNAMIC
                    } else {
                        EdgeFlags::NONE
                    };
                    if let Some(member) = lookup_member_direct(idx, fn_nid, &eref.target_name) {
                        return Some((member, 93, dyn_flag));
                    }
                    if let Some(member) =
                        find_member_in_supertypes(idx, supertypes, fn_nid, &eref.target_name)
                    {
                        return Some((member, 90, dyn_flag));
                    }
                } else if matches!(fn_sym.kind, NodeKind::Function | NodeKind::Method)
                    && let Some(sig) = fn_sym.signature.as_deref()
                    && let Some(ret_ty) = parse_return_type_from_signature(sig)
                    && let Some(type_nid) = resolve_type_name(idx, file, bindings, &ret_ty, None)
                {
                    let dyn_flag = if is_abstract_interface_kind(idx, type_nid) {
                        EdgeFlags::DYNAMIC
                    } else {
                        EdgeFlags::NONE
                    };
                    if let Some(member) = lookup_member_direct(idx, type_nid, &eref.target_name) {
                        return Some((member, 92, dyn_flag));
                    }
                    if let Some(member) =
                        find_member_in_supertypes(idx, supertypes, type_nid, &eref.target_name)
                    {
                        return Some((member, 89, dyn_flag));
                    }
                }
            }
        }
    }

    // Resolve receiver variable -> declared TypeName via local/file hints, or directly as TypeName
    let certain_type = type_hints.certain_type(caller_sym.map(|s| s.name.as_str()), recv);
    let hint_type = if is_common_method_name(&eref.target_name) {
        type_hints.likely_type(caller_sym.map(|s| s.name.as_str()), recv)
    } else {
        certain_type.or_else(|| type_hints.file_wide.get(clean_recv).map(String::as_str))
    };

    let candidate_type_name = hint_type.unwrap_or(clean_recv);

    if let Some(type_nid) = resolve_type_name(idx, file, bindings, candidate_type_name, None) {
        let dyn_flag = if is_abstract_interface_kind(idx, type_nid) {
            EdgeFlags::DYNAMIC
        } else {
            EdgeFlags::NONE
        };
        if let Some(member) = lookup_member_direct(idx, type_nid, &eref.target_name) {
            return Some((member, 93, dyn_flag));
        }
        if let Some(member) =
            find_member_in_supertypes(idx, supertypes, type_nid, &eref.target_name)
        {
            return Some((member, 90, dyn_flag));
        }
    }

    // 2d. Direct member-by-owner-name lookup (e.g., `UserService::create` or `UserService.create`)
    if let Some(members) = idx.members_by_owner_name.get(candidate_type_name)
        && let Some(nids) = members.get(&eref.target_name)
        && (nids.len() == 1 || !is_common_method_name(&eref.target_name))
    {
        let reachable: Vec<NodeId> = nids
            .iter()
            .copied()
            .filter(|n| idx.node_by_id.get(n).is_some_and(|s| gate.is_reachable(s)))
            .collect();
        if let Some(best) =
            pick_best_candidate(idx, &reachable, eref.edge_kind, file.lang_code, from_nid)
        {
            return Some((best, 91, EdgeFlags::NONE));
        }
    }

    None
}

/// Extract the callee or constructor type name from an inline call receiver such as
/// `Leaf()`, `Leaf(1, 2)`, `new Leaf()`, `(new Leaf())`, `new pkg.Leaf<T>()`, or `this.mk()`.
pub(crate) fn extract_inline_ctor_type_name(recv: &str) -> Option<&str> {
    let mut s = recv.trim();
    while s.starts_with('(') && s.ends_with(')') && s.len() >= 2 {
        let inner = &s[1..s.len() - 1];
        let mut depth = 0i32;
        let mut balanced = true;
        for ch in inner.chars() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth < 0 {
                        balanced = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if balanced && depth == 0 {
            s = inner.trim();
        } else {
            break;
        }
    }
    if let Some(rest) = s.strip_prefix("new ") {
        s = rest.trim_start();
    }
    if !s.ends_with(')') {
        return None;
    }
    let open = s.find('(')?;
    let mut head = s[..open].trim();
    head = head
        .strip_prefix("this.")
        .or_else(|| head.strip_prefix("self."))
        .unwrap_or(head)
        .trim();
    if let Some(lt) = head.find('<') {
        head = head[..lt].trim();
    }
    if head.is_empty()
        || !head
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '$' | '.' | ':'))
    {
        return None;
    }
    Some(head)
}

pub(crate) fn resolve_type_name(
    idx: &WorkspaceIndex<'_>,
    file: &ResolvedFileInput,
    bindings: Option<&FileImportBindings>,
    type_name: &str,
    receiver: Option<&str>,
) -> Option<NodeId> {
    let clean = type_name
        .trim()
        .trim_start_matches('&')
        .trim_start_matches('*')
        .split('<')
        .next()
        .unwrap_or(type_name)
        .trim();
    if clean.is_empty() {
        return None;
    }
    // `use std::path::Path` rules out every `Path` of the workspace.
    if bindings.is_some_and(|b| {
        !b.named_bindings.contains_key(clean)
            && (b.external.contains(clean) || receiver.is_some_and(|r| b.is_external(r)))
    }) {
        return None;
    }

    // 1. Imported binding
    if let Some(b) = bindings {
        if let Some(recv) = receiver
            && let Some(tfiles) = b.namespace_bindings.get(recv)
        {
            for &tfid in tfiles {
                if let Some(nids) = idx.by_file_and_name.get(&(tfid, clean.to_owned()))
                    && let Some(t) = pick_type_candidate(idx, nids, file.lang_code)
                {
                    return Some(t);
                }
            }
        }
        if let Some(nids) = b.named_bindings.get(clean)
            && let Some(t) = pick_type_candidate(idx, nids, file.lang_code)
        {
            return Some(t);
        }
    }

    // 2. Same file
    if let Some(nids) = idx.by_file_and_name.get(&(file.file_id, clean.to_owned()))
        && let Some(t) = pick_type_candidate(idx, nids, file.lang_code)
    {
        return Some(t);
    }

    // 3. Same package. A Go module is one package here, but its directories are not.
    if file.language == "go" {
        return go_type(idx, file, bindings, clean);
    }
    let has_implicit_pkg_scope = matches!(
        file.language.as_str(),
        "java"
            | "csharp"
            | "ruby"
            | "kotlin"
            | "swift"
            | "cpp"
            | "c"
            | "objc"
            | "scala"
            | "php"
            | "dart"
            | "rust"
    );
    if has_implicit_pkg_scope
        && let Some(nids) = idx.by_pkg_and_name.get(&(file.pkg_id, clean.to_owned()))
        && let Some(t) = pick_unique_type_candidate(idx, nids, file.lang_code, file.is_test_file)
    {
        return Some(t);
    }

    // 4. Unique global type (respecting test isolation and Gate-4 exported preference)
    if let Some(nids) = idx.global_by_name.get(clean) {
        let allow_alias = is_js_ts_family(file.lang_code);
        let mut filtered: Vec<NodeId> = nids
            .iter()
            .copied()
            .filter(|&nid| {
                idx.node_by_id.get(&nid).is_some_and(|s| {
                    (is_type_node_kind(s.kind) || (allow_alias && s.kind == NodeKind::TypeAlias))
                        && shares_types(s.lang_code, file.lang_code)
                        && (file.is_test_file || !s.is_test)
                        && idx.can_link(file, bindings, s, file.is_test_file)
                })
            })
            .collect();
        if filtered.iter().any(|nid| {
            idx.node_by_id
                .get(nid)
                .is_some_and(|s| s.lang_code == file.lang_code)
        }) {
            filtered.retain(|nid| {
                idx.node_by_id
                    .get(nid)
                    .is_some_and(|s| s.lang_code == file.lang_code)
            });
        }
        if filtered.iter().any(|nid| {
            idx.node_by_id.get(nid).is_some_and(|s| s.is_exported)
        }) {
            filtered.retain(|nid| {
                idx.node_by_id.get(nid).is_some_and(|s| s.is_exported)
            });
        }
        if filtered.len() > 1 {
            let same_pkg: Vec<NodeId> = filtered
                .iter()
                .copied()
                .filter(|nid| {
                    idx.node_by_id
                        .get(nid)
                        .is_some_and(|s| s.pkg_id == file.pkg_id)
                })
                .collect();
            if same_pkg.len() == 1 {
                return Some(same_pkg[0]);
            }
        }
        if filtered.len() == 1 {
            return Some(filtered[0]);
        }
    }

    None
}

/// The Go type `name` as a file means it: from its own directory, else from the one imported
/// package that has it, else the only one there is.
fn go_type(
    idx: &WorkspaceIndex<'_>,
    file: &ResolvedFileInput,
    bindings: Option<&FileImportBindings>,
    name: &str,
) -> Option<NodeId> {
    let dir_of = |f: &FileId| idx.path_by_file.get(f).map(|p| parent_posix_dir(p));
    let types: Vec<(NodeId, Option<&str>)> = idx
        .global_by_name
        .get(name)?
        .iter()
        .filter_map(|&n| {
            let s = idx.node_by_id.get(&n)?;
            (is_type_node_kind(s.kind)
                && s.lang_code == file.lang_code
                && (file.is_test_file || !s.is_test))
                .then(|| (n, dir_of(&s.file_id)))
        })
        .collect();
    if let [(only, _)] = types[..] {
        return Some(only);
    }
    let own = Some(parent_posix_dir(&file.rel_path));
    let here: Vec<NodeId> = types.iter().filter(|(_, d)| *d == own).map(|&(n, _)| n).collect();
    if let Some(t) = pick_type_candidate(idx, &here, file.lang_code) {
        return Some(t);
    }
    let imported = &bindings?.imported_files;
    let mut reachable =
        types.iter().filter(|(_, d)| imported.iter().any(|f| dir_of(f) == *d)).map(|&(n, _)| n);
    let first = reachable.next()?;
    reachable.next().is_none().then_some(first)
}

pub(crate) fn find_enclosing_type_for_sym(
    idx: &WorkspaceIndex<'_>,
    file: &ResolvedFileInput,
    sym: &AllocatedSymbol,
) -> Option<NodeId> {
    if is_type_node_kind(sym.kind) {
        return Some(sym.nid);
    }
    let mut cur_parent = sym.parent_key.as_deref();
    let mut hops = 0;
    while let Some(pk) = cur_parent
        && hops < 8
    {
        hops += 1;
        let &parent_nid = file.local_key_map.get(pk)?;
        let parent_sym = idx.node_by_id.get(&parent_nid)?;
        if is_type_node_kind(parent_sym.kind) {
            return Some(parent_nid);
        }
        cur_parent = parent_sym.parent_key.as_deref();
    }

    // Fallback: parse `qualified_name` prefix (`UserService::save` -> `UserService`)
    if let Some(owner_name) = owner_name_from_qname(&sym.qualified_name, &sym.name)
        && let Some(nids) = idx
            .by_file_and_name
            .get(&(file.file_id, owner_name.to_owned()))
        && let Some(t) = pick_type_candidate(idx, nids, file.lang_code)
    {
        return Some(t);
    }
    None
}

pub(crate) fn lookup_member_direct(
    idx: &WorkspaceIndex<'_>,
    type_nid: NodeId,
    member_name: &str,
) -> Option<NodeId> {
    idx.members_by_owner
        .get(&type_nid)?
        .get(member_name)?
        .first()
        .copied()
}

/// Like [`lookup_member_direct`], but prefers another overload over the caller itself, so that a
/// delegating overload is not reported as recursion.
fn lookup_own_member(
    idx: &WorkspaceIndex<'_>,
    type_nid: NodeId,
    member_name: &str,
    from_nid: NodeId,
) -> Option<NodeId> {
    let members = idx.members_by_owner.get(&type_nid)?.get(member_name)?;
    members
        .iter()
        .find(|&&m| m != from_nid)
        .or_else(|| members.first())
        .copied()
}

pub(crate) fn find_member_in_supertypes(
    idx: &WorkspaceIndex<'_>,
    supertypes: &HashMap<NodeId, Vec<NodeId>>,
    start_type: NodeId,
    member_name: &str,
) -> Option<NodeId> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(start_type);
    if let Some(parents) = supertypes.get(&start_type) {
        for &p in parents {
            if visited.insert(p) {
                queue.push_back((p, 1usize));
            }
        }
    }

    while let Some((curr, depth)) = queue.pop_front() {
        if let Some(member) = lookup_member_direct(idx, curr, member_name) {
            return Some(member);
        }
        if depth < 8
            && let Some(parents) = supertypes.get(&curr)
        {
            for &p in parents {
                if visited.insert(p) {
                    queue.push_back((p, depth + 1));
                }
            }
        }
    }
    None
}

// ============================================================================
// Pass 3: Same-File & Same-Package Exact Match
// ============================================================================

pub(crate) fn resolve_pass3(
    idx: &WorkspaceIndex<'_>,
    file: &ResolvedFileInput,
    bindings: Option<&FileImportBindings>,
    type_hints: &FileTypeHints,
    eref: &ExtractedRef,
    from_nid: NodeId,
    caller_is_test: bool,
) -> Option<(NodeId, u8)> {
    if matches!(eref.edge_kind, EdgeKind::Imports | EdgeKind::Exports) {
        return None;
    }

    let gate = ReceiverGate::new(idx, file, bindings, type_hints, eref, from_nid);
    let admitted = |nids: &[NodeId]| -> Vec<NodeId> {
        let mut out = filter_candidates(idx, nids, eref, file.lang_code, from_nid, caller_is_test);
        out.retain(|nid| idx.node_by_id.get(nid).is_some_and(|s| gate.admits(s)));
        out
    };

    // 3a. Same-file exact match (confidence = 90)
    if let Some(nids) = idx
        .by_file_and_name
        .get(&(file.file_id, eref.target_name.clone()))
    {
        let filtered = admitted(nids);
        if let Some(best) = select_unambiguous_pass3(idx, &filtered, eref.receiver.as_deref()) {
            return Some((best, 90));
        }
    }

    // 3b. Same-package exact match (confidence = 80)
    if let Some(nids) = idx
        .by_pkg_and_name
        .get(&(file.pkg_id, eref.target_name.clone()))
    {
        let filtered = admitted(nids);
        if let Some(best) = select_unambiguous_pass3(idx, &filtered, eref.receiver.as_deref()) {
            return Some((best, 80));
        }
    }

    None
}

fn select_unambiguous_pass3(
    idx: &WorkspaceIndex<'_>,
    cands: &[NodeId],
    receiver: Option<&str>,
) -> Option<NodeId> {
    if cands.is_empty() {
        return None;
    }
    if cands.len() == 1 {
        return Some(cands[0]);
    }

    // Prefer candidate whose owner/qualified_name matches receiver if present.
    if let Some(recv) = receiver {
        let recv_matches: Vec<NodeId> = cands
            .iter()
            .copied()
            .filter(|&nid| {
                idx.node_by_id.get(&nid).is_some_and(|s| {
                    owner_name_from_qname(&s.qualified_name, &s.name)
                        .is_some_and(|o| o.eq_ignore_ascii_case(recv))
                })
            })
            .collect();
        if recv_matches.len() == 1 {
            return Some(recv_matches[0]);
        }
    }

    // Prefer exported definitions.
    let exported: Vec<NodeId> = cands
        .iter()
        .copied()
        .filter(|&nid| idx.node_by_id.get(&nid).is_some_and(|s| s.is_exported))
        .collect();
    if exported.len() == 1 {
        return Some(exported[0]);
    }

    None
}

// ============================================================================
// Pass 5: Roaring Package-Scope Bitmap-Gated Global Fallback
// ============================================================================

pub(crate) enum Pass5Outcome {
    Resolved { dst: NodeId, confidence: u8 },
    Ambiguous { candidate_qnames: Vec<String> },
    Unresolved,
}

pub(crate) fn resolve_pass5(
    idx: &WorkspaceIndex<'_>,
    file: &ResolvedFileInput,
    bindings: Option<&FileImportBindings>,
    type_hints: &FileTypeHints,
    eref: &ExtractedRef,
    from_nid: NodeId,
    caller_is_test: bool,
) -> Pass5Outcome {
    if matches!(eref.edge_kind, EdgeKind::Imports | EdgeKind::Exports) {
        return Pass5Outcome::Unresolved;
    }

    let Some(raw_nids) = idx.global_by_name.get(&eref.target_name) else {
        return Pass5Outcome::Unresolved;
    };

    let gate = ReceiverGate::new(idx, file, bindings, type_hints, eref, from_nid);

    // O(|raw_nids|) direct candidate filtering — zero RoaringBitmap container merges!
    // Preserves 100% identical gate order and determinism as the bitmap pipeline.
    let mut cands: Vec<&AllocatedSymbol> = Vec::with_capacity(raw_nids.len().min(16));
    // Same-language namesakes that the gate turned down, for the report only.
    let mut refused: Vec<&AllocatedSymbol> = Vec::new();
    for &nid in raw_nids {
        if nid == from_nid {
            continue;
        }
        let Some(&sym) = idx.node_by_id.get(&nid) else {
            continue;
        };
        // Gate 1: Strict test-isolation — prod callers NEVER see test definitions!
        if !caller_is_test && (sym.is_test || idx.test_files.contains(&sym.file_id)) {
            continue;
        }
        // Gate 1b: a standard-library method name needs receiver evidence.
        if !gate.admits(sym) {
            if gate.receiver.is_none()
                && sym.lang_code == file.lang_code
                && pass5_kind_matches(eref.edge_kind, sym.kind)
            {
                refused.push(sym);
            }
            continue;
        }
        cands.push(sym);
    }
    if cands.is_empty() {
        if refused.len() < 2 || gate.shape == Some(CallShape::OnExpression) {
            return Pass5Outcome::Unresolved;
        }
        refused.sort_unstable_by_key(|s| s.nid);
        return Pass5Outcome::Ambiguous {
            candidate_qnames: refused.iter().take(8).map(|s| s.qualified_name.clone()).collect(),
        };
    }

    // Gate 2: Language family — global fallback stays within the same language family.
    let has_same_lang = cands.iter().any(|s| s.lang_code == file.lang_code);
    if has_same_lang {
        cands.retain(|s| s.lang_code == file.lang_code);
    } else if !is_js_ts_family(file.lang_code) {
        return Pass5Outcome::Unresolved;
    } else {
        cands.retain(|s| is_js_ts_family(s.lang_code));
        if cands.is_empty() {
            return Pass5Outcome::Unresolved;
        }
    }

    // Gate 3: Kind-compatibility gate (strict so type edges never bind to methods/variables).
    if pass5_has_kind_filter(eref.edge_kind) {
        cands.retain(|s| pass5_kind_matches(eref.edge_kind, s.kind));
        if cands.is_empty() {
            return Pass5Outcome::Unresolved;
        }
    }

    // Gate 4: Visibility — prefer exported definitions globally.
    if cands.iter().any(|s| s.is_exported) {
        cands.retain(|s| s.is_exported);
    }

    // Gate 5: Package-scope narrowing if caller's own package matches uniquely.
    if cands.len() > 1 {
        let same_pkg_count = cands.iter().filter(|s| s.pkg_id == file.pkg_id).count();
        if same_pkg_count == 1 {
            cands.retain(|s| s.pkg_id == file.pkg_id);
        }
    }

    // Receiver owner hint narrowing if `receiver` is present.
    if cands.len() > 1
        && let Some(recv) = eref.receiver.as_deref()
    {
        let matched_count = cands
            .iter()
            .filter(|sym| {
                owner_name_from_qname(&sym.qualified_name, &sym.name)
                    .is_some_and(|o| o.eq_ignore_ascii_case(recv))
            })
            .count();
        if matched_count == 1 {
            cands.retain(|sym| {
                owner_name_from_qname(&sym.qualified_name, &sym.name)
                    .is_some_and(|o| o.eq_ignore_ascii_case(recv))
            });
        }
    }

    let count = cands.len();
    if count == 0 {
        return Pass5Outcome::Unresolved;
    }
    if count == 1 {
        return Pass5Outcome::Resolved {
            dst: cands[0].nid,
            confidence: 35,
        };
    }

    // Deterministic ascending `NodeId` order for ambiguous candidate reporting.
    cands.sort_unstable_by_key(|s| s.nid);
    cands.dedup_by_key(|s| s.nid);
    if cands.len() == 1 {
        return Pass5Outcome::Resolved {
            dst: cands[0].nid,
            confidence: 35,
        };
    }

    let mut distinct_pkgs: BTreeSet<PackageId> = BTreeSet::new();
    let mut qnames: Vec<String> = Vec::with_capacity(cands.len().min(8));
    for sym in cands.iter().take(8) {
        distinct_pkgs.insert(sym.pkg_id);
        qnames.push(sym.qualified_name.clone());
    }

    if cands.len() > PASS5_MAX_AMBIGUOUS_CANDIDATES || distinct_pkgs.len() > 1 {
        return Pass5Outcome::Ambiguous {
            candidate_qnames: qnames,
        };
    }

    Pass5Outcome::Ambiguous {
        candidate_qnames: qnames,
    }
}

#[inline]
pub(crate) const fn pass5_has_kind_filter(edge_kind: EdgeKind) -> bool {
    matches!(
        edge_kind,
        EdgeKind::Calls
            | EdgeKind::Extends
            | EdgeKind::Implements
            | EdgeKind::Instantiates
            | EdgeKind::TypeOf
            | EdgeKind::Returns
            | EdgeKind::Decorates
    )
}

#[inline]
pub(crate) const fn pass5_kind_matches(edge_kind: EdgeKind, node_kind: NodeKind) -> bool {
    match edge_kind {
        EdgeKind::Calls => matches!(
            node_kind,
            NodeKind::Function
                | NodeKind::Method
                | NodeKind::Class
                | NodeKind::Struct
                | NodeKind::Component
                | NodeKind::Route
                | NodeKind::Variable
                | NodeKind::Constant
        ),
        EdgeKind::Extends | EdgeKind::Implements => matches!(
            node_kind,
            NodeKind::Class
                | NodeKind::Struct
                | NodeKind::Interface
                | NodeKind::Trait
                | NodeKind::Protocol
                | NodeKind::Enum
                | NodeKind::TypeAlias
        ),
        EdgeKind::Instantiates => matches!(
            node_kind,
            NodeKind::Class
                | NodeKind::Struct
                | NodeKind::Interface
                | NodeKind::Trait
                | NodeKind::Protocol
                | NodeKind::Enum
                | NodeKind::EnumMember
        ),
        EdgeKind::TypeOf | EdgeKind::Returns => matches!(
            node_kind,
            NodeKind::Class
                | NodeKind::Struct
                | NodeKind::Interface
                | NodeKind::Trait
                | NodeKind::Protocol
                | NodeKind::Enum
                | NodeKind::TypeAlias
                | NodeKind::Union
        ),
        EdgeKind::Decorates => matches!(
            node_kind,
            NodeKind::Function | NodeKind::Class | NodeKind::Method
        ),
        _ => true,
    }
}

// ============================================================================
// Pass 4 Helper: Contract -> NodeId Binding
// ============================================================================

/// True for filesystem-convention HTTP producer contracts whose `symbol_name` is an uppercase
/// HTTP verb placeholder (`GET`, `POST`, ...) at file line 1 (e.g. Next.js `app/page.tsx`,
/// `app/api/items/route.ts`, Astro, Nuxt, Expo). Their handler must live inside `contract.file_id`
/// and never bind to an unrelated `GET` function in another file of the package.
fn is_file_convention_verb_contract(contract: &EmittedContract) -> bool {
    contract.contract_type == ContractKind::Http
        && contract.role == ContractRole::Producer
        && contract.line <= 1
        && contract.symbol_name.as_deref().is_some_and(|s| {
            matches!(
                s,
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" | "ANY"
            )
        })
}

fn resolve_route_handler_node(
    idx: &WorkspaceIndex<'_>,
    export_graph: &ModuleExportGraph,
    bindings: Option<&FileImportBindings>,
    contract: &EmittedContract,
    pkg_id: PackageId,
    route_nid: NodeId,
) -> Option<NodeId> {
    let contract_lang = idx
        .nodes_by_file
        .get(&contract.file_id)
        .and_then(|nids| nids.first())
        .and_then(|nid| idx.node_by_id.get(nid))
        .map(|s| s.lang_code);
    let is_handler_sym = |nid: NodeId| -> bool {
        nid != route_nid
            && idx.node_by_id.get(&nid).is_some_and(|s| {
                !matches!(
                    s.kind,
                    NodeKind::File | NodeKind::Route | NodeKind::Import | NodeKind::Export
                ) && contract_lang
                    .is_none_or(|rl| route_handler_languages_compatible(rl, s.lang_code))
            })
    };
    let file_convention_verb = is_file_convention_verb_contract(contract);

    if let Some(sym_name) = contract.symbol_name.as_deref() {
        let leaf = sym_name.rsplit(['.', ':']).next().unwrap_or(sym_name);
        // 1. Same-file symbol match
        if let Some(nids) = idx
            .by_file_and_name
            .get(&(contract.file_id, leaf.to_owned()))
            && let Some(&hit) = nids.iter().find(|&&n| is_handler_sym(n))
        {
            return Some(hit);
        }
        if !file_convention_verb {
            // 2. Imported symbol via Pass 1 bindings (`import { handleCheckout } from './handlers'`)
            if let Some(b) = bindings
                && let Some(nids) = b.named_bindings.get(leaf)
                && let Some(&hit) = nids.iter().find(|&&n| is_handler_sym(n))
            {
                return Some(hit);
            }
            // 3. Same-package symbol match
            if let Some(nids) = idx.by_pkg_and_name.get(&(pkg_id, leaf.to_owned()))
                && let Some(&hit) = nids.iter().find(|&&n| is_handler_sym(n))
            {
                return Some(hit);
            }
        }
    }

    // 4. Closest enclosing non-file, non-route, non-import symbol spanning `contract.line`.
    if let Some(nids) = idx.nodes_by_file.get(&contract.file_id) {
        let mut best: Option<(u32, NodeId)> = None;
        for &nid in nids {
            if !is_handler_sym(nid) {
                continue;
            }
            let Some(sym) = idx.node_by_id.get(&nid) else {
                continue;
            };
            if sym.start_line <= contract.line && contract.line <= sym.end_line {
                let span_len = sym.end_line.saturating_sub(sym.start_line);
                if best.is_none_or(|(best_len, _)| span_len < best_len) {
                    best = Some((span_len, nid));
                }
            }
        }
        if let Some((_, nid)) = best {
            return Some(nid);
        }
        // For file-system page routes (e.g. Next.js `app/page.tsx` at line 1 with no exported
        // HTTP verb function), prefer the file's default-exported component over the File node.
        if contract.line <= 1
            && contract.contract_type == ContractKind::Http
            && contract.role == ContractRole::Producer
        {
            if let Some(&def_nid) = nids.iter().find(|&&nid| {
                is_handler_sym(nid)
                    && idx
                        .node_by_id
                        .get(&nid)
                        .is_some_and(|s| (s.flags & NODE_FLAG_DEFAULT_EXPORT) != 0)
            }) {
                return Some(def_nid);
            }
            if let Some(def_nid) = export_graph
                .lookup(idx, &[contract.file_id], "default")
                .into_iter()
                .find(|&nid| is_handler_sym(nid))
            {
                return Some(def_nid);
            }
        }
    }
    None
}

const DJANGO_PACK_ID: &str = "django";
const DJANGO_VIEW_DISPATCH: &str = "django-view-dispatch";

/// Methods that Django's `View.dispatch` can call.
const VIEW_VERBS: &[&str] = &["get", "post", "put", "patch", "delete", "head", "options"];

/// (view class, verb method, line of the method) for every class-based view that `file` defines.
/// A view is a class whose own name or base class ends in `View` (`View`, `APIView`, `ListView`).
fn django_view_methods(file: &ResolvedFileInput) -> Vec<(NodeId, NodeId, u32)> {
    let is_view = |class: &AllocatedSymbol| {
        class.kind == NodeKind::Class
            && (class.name.ends_with("View")
                || file.refs.iter().any(|r| {
                    r.edge_kind == EdgeKind::Extends
                        && r.from_key == class.local_key
                        && r.target_name.ends_with("View")
                }))
    };
    let views: HashMap<&str, NodeId> = file
        .nodes
        .iter()
        .filter(|s| is_view(s))
        .map(|s| (s.local_key.as_str(), s.nid))
        .collect();
    file.nodes
        .iter()
        .filter(|s| s.kind == NodeKind::Method && VIEW_VERBS.contains(&s.name.as_str()))
        .filter_map(|m| Some((*views.get(m.parent_key.as_deref()?)?, m.nid, m.start_line)))
        .collect()
}

/// Method of the class-based view `view` that serves the verb of an HTTP client call. `None` when
/// the client does not state a verb, or the view inherits the method.
fn view_method(idx: &WorkspaceIndex<'_>, link: &ContractLink, view: NodeId) -> Option<NodeId> {
    if link.contract_type != ContractKind::Http
        || link.from.framework_id != DJANGO_PACK_ID
        || idx.node_by_id.get(&view)?.kind != NodeKind::Class
    {
        return None;
    }
    let (verb, _) = parse_http_contract_key(&link.to.key)?;
    let verb = verb.to_ascii_lowercase();
    VIEW_VERBS
        .contains(&verb.as_str())
        .then(|| lookup_member_direct(idx, view, &verb))
        .flatten()
}

/// Contract key for the metadata of a cross-tier edge. A client that does not state its method
/// (`fetch(url, init)`) gives `http::ANY->POST::/orders`, because the key of the server alone would
/// say that the client sends `POST`.
fn cross_tier_key(link: &ContractLink) -> String {
    if link.contract_type == ContractKind::Http
        && let Some((server, path)) = parse_http_contract_key(&link.normalized_key)
        && let Some(("ANY", _)) = parse_http_contract_key(&link.to.key)
        && server != "ANY"
    {
        return format!("http::ANY->{server}::{path}");
    }
    link.normalized_key.clone()
}

/// The name that the imported module itself uses for `local`.
pub(crate) fn exported_name<'n>(aliases: &'n [ImportBinding], local: &'n str) -> &'n str {
    aliases
        .iter()
        .find(|b| b.local == local)
        .and_then(|b| b.exported.as_deref())
        .unwrap_or(local)
}

/// What the file of a route imports.
struct RouteImports<'a> {
    bindings: Option<&'a FileImportBindings>,
    /// Local name -> exported name; the import table does not keep an alias.
    aliases: &'a [ImportBinding],
    /// A plain name of another file is visible only through an import (JS/TS, Python). Also true
    /// for a file whose facts are not loaded.
    needs_import: bool,
}

impl<'a> RouteImports<'a> {
    fn of(
        file_id: FileId,
        import_table: &'a HashMap<FileId, FileImportBindings>,
        files: &HashMap<FileId, (&'a ResolvedFileInput, Option<String>)>,
    ) -> Self {
        let file = files.get(&file_id).map(|(f, _)| *f);
        Self {
            bindings: import_table.get(&file_id),
            aliases: file.map_or(&[], |f| f.file_facts.import_bindings.as_slice()),
            needs_import: file
                .is_none_or(|f| f.language == "python" || is_js_ts_family(f.lang_code)),
        }
    }

    fn exported<'n>(&'n self, local: &'n str) -> &'n str {
        exported_name(self.aliases, local)
    }
}

/// The node that a contract stands for. The handler of a route is often defined in another file
/// than the route (`path("orders/", views.orders)`), and then it, not the route table, is the node.
fn resolve_contract_endpoint(
    idx: &WorkspaceIndex<'_>,
    export_graph: &ModuleExportGraph,
    imports: &RouteImports<'_>,
    stored: Option<&StoredContractNodes>,
    contract: &EmittedContract,
) -> Option<NodeId> {
    let is_http_route =
        contract.contract_type == ContractKind::Http && contract.role == ContractRole::Producer;
    if !is_http_route {
        return resolve_contract_node(idx, export_graph, contract);
    }
    let site = (contract.file_id, contract.line, contract.key.clone());
    stored
        .and_then(|s| s.get(&site).copied())
        .filter(|&nid| {
            is_handler_node(idx, nid) && idx.node_by_id[&nid].file_id != contract.file_id
        })
        .or_else(|| resolve_handler_in_other_file(idx, imports, contract))
        .or_else(|| resolve_contract_node(idx, export_graph, contract))
}

fn is_handler_node(idx: &WorkspaceIndex<'_>, nid: NodeId) -> bool {
    idx.node_by_id.get(&nid).is_some_and(|s| {
        matches!(s.kind, NodeKind::Function | NodeKind::Method | NodeKind::Class)
    })
}

/// The one symbol outside the file of the route that its handler name can mean: an imported one,
/// or one of the same package. For a qualified name (`views.orders`, `OrderController::show`) the
/// qualifier must name its file or its class, and the directory of the route breaks a tie. A plain
/// name without an import reaches only the same directory, and only in a language that allows it.
fn resolve_handler_in_other_file(
    idx: &WorkspaceIndex<'_>,
    imports: &RouteImports<'_>,
    contract: &EmittedContract,
) -> Option<NodeId> {
    if is_file_convention_verb_contract(contract) {
        return None;
    }
    let name = contract.symbol_name.as_deref()?;
    let mut parts = name.rsplit(['.', ':']).filter(|s| !s.is_empty());
    let leaf = parts.next()?;
    let qualifier = parts.next();
    if idx.by_file_and_name.contains_key(&(contract.file_id, leaf.to_owned())) {
        return None;
    }
    let leaf = if qualifier.is_none() { imports.exported(leaf) } else { leaf };
    let handler_in = |nids: Option<&Vec<NodeId>>| {
        nids?.iter().copied().find(|&n| is_handler_node(idx, n))
    };
    if let Some(b) = imports.bindings {
        // `views.orders` with `from . import views`, or an imported `orders`.
        let by_module = qualifier
            .and_then(|q| b.namespace_bindings.get(q))
            .into_iter()
            .flatten()
            .find_map(|&f| handler_in(idx.by_file_and_name.get(&(f, leaf.to_owned()))));
        let imported = by_module.or_else(|| handler_in(b.named_bindings.get(leaf)));
        if imported.is_some() {
            return imported;
        }
    }
    let pkg_id = *idx.pkg_by_file.get(&contract.file_id)?;
    let path_of = |s: &AllocatedSymbol| idx.path_by_file.get(&s.file_id).copied().unwrap_or("");
    let route_dir = parent_posix_dir(idx.path_by_file.get(&contract.file_id)?);
    if qualifier.is_none() && imports.needs_import {
        return None;
    }
    let candidates: Vec<&AllocatedSymbol> = idx
        .by_pkg_and_name
        .get(&(pkg_id, leaf.to_owned()))?
        .iter()
        .filter(|&&n| is_handler_node(idx, n))
        .filter_map(|n| idx.node_by_id.get(n).copied())
        .filter(|s| {
            qualifier.map_or(parent_posix_dir(path_of(s)) == route_dir, |q| {
                owner_name_from_qname(&s.qualified_name, &s.name) == Some(q)
                    || path_container_names(path_of(s)).any(|c| c == q)
            })
        })
        .collect();
    let mut near = candidates
        .iter()
        .filter(|s| parent_posix_dir(path_of(s)) == route_dir);
    match (&candidates[..], near.next(), near.next()) {
        ([only], _, _) => Some(only.nid),
        (_, Some(only), None) => Some(only.nid),
        _ => None,
    }
}

fn resolve_contract_node(
    idx: &WorkspaceIndex<'_>,
    export_graph: &ModuleExportGraph,
    contract: &EmittedContract,
) -> Option<NodeId> {
    // 1. Exact non-plumbing symbol name match in the contract's file.
    if let Some(sym_name) = contract.symbol_name.as_deref()
        && let Some(nids) = idx
            .by_file_and_name
            .get(&(contract.file_id, sym_name.to_owned()))
        && let Some(&first) = nids.iter().find(|&&nid| {
            idx.node_by_id.get(&nid).is_some_and(|s| {
                !matches!(
                    s.kind,
                    NodeKind::File | NodeKind::Route | NodeKind::Import | NodeKind::Export
                )
            })
        })
    {
        return Some(first);
    }

    // 2. Closest enclosing non-file symbol spanning `contract.line`.
    if let Some(nids) = idx.nodes_by_file.get(&contract.file_id) {
        let mut best: Option<(u32, NodeId)> = None;
        for &nid in nids {
            let Some(sym) = idx.node_by_id.get(&nid) else {
                continue;
            };
            if matches!(sym.kind, NodeKind::File | NodeKind::Import | NodeKind::Export) {
                continue;
            }
            if sym.start_line <= contract.line && contract.line <= sym.end_line {
                let span_len = sym.end_line.saturating_sub(sym.start_line);
                if best.is_none_or(|(best_len, _)| span_len < best_len) {
                    best = Some((span_len, nid));
                }
            }
        }
        if let Some((_, nid)) = best {
            return Some(nid);
        }
        // For file-system page routes (e.g. Next.js `app/page.tsx` at line 1 with no exported
        // HTTP verb function), prefer the file's default-exported component over the File node.
        if contract.line <= 1
            && contract.contract_type == ContractKind::Http
            && contract.role == ContractRole::Producer
        {
            if let Some(&def_nid) = nids.iter().find(|nid| {
                idx.node_by_id.get(nid).is_some_and(|s| {
                    (s.flags & NODE_FLAG_DEFAULT_EXPORT) != 0
                        && !matches!(
                            s.kind,
                            NodeKind::File | NodeKind::Route | NodeKind::Import | NodeKind::Export
                        )
                })
            }) {
                return Some(def_nid);
            }
            if let Some(def_nid) = export_graph
                .lookup(idx, &[contract.file_id], "default")
                .into_iter()
                .find(|nid| {
                    idx.node_by_id.get(nid).is_some_and(|s| {
                        !matches!(
                            s.kind,
                            NodeKind::File | NodeKind::Route | NodeKind::Import | NodeKind::Export
                        )
                    })
                })
            {
                return Some(def_nid);
            }
        }
    }

    // 3. Fallback to the file node itself (e.g., `.env`, `.sql` migration, top-level route registration).
    idx.file_node_by_file.get(&contract.file_id).copied()
}

// ============================================================================
// Utility & Filtering Helpers
// ============================================================================

fn should_resolve_file(file_id: FileId, target_files: Option<&HashSet<FileId>>) -> bool {
    match target_files {
        Some(set) => set.contains(&file_id),
        None => true,
    }
}

fn resolve_from_nid(
    file: &ResolvedFileInput,
    idx: &WorkspaceIndex<'_>,
    from_key: &str,
) -> Option<NodeId> {
    file.local_key_map
        .get(from_key)
        .copied()
        .or_else(|| idx.file_node_by_file.get(&file.file_id).copied())
}

fn is_disallowed_self_loop(edge: &ResolvedEdge, idx: &WorkspaceIndex<'_>) -> bool {
    if edge.src != edge.dst {
        return false;
    }
    // Always forbid self-loops on structural/hierarchy/import edges or on File/Type nodes.
    if !matches!(edge.kind, EdgeKind::Calls) {
        return true;
    }
    idx.node_by_id
        .get(&edge.src)
        .is_none_or(|s| !matches!(s.kind, NodeKind::Function | NodeKind::Method))
}

fn filter_candidates(
    idx: &WorkspaceIndex<'_>,
    nids: &[NodeId],
    eref: &ExtractedRef,
    caller_lang: u8,
    from_nid: NodeId,
    caller_is_test: bool,
) -> Vec<NodeId> {
    let mut out: Vec<NodeId> = nids
        .iter()
        .copied()
        .filter(|&nid| {
            if nid == from_nid && eref.edge_kind != EdgeKind::Calls {
                return false;
            }
            let Some(sym) = idx.node_by_id.get(&nid) else {
                return false;
            };
            if !caller_is_test && sym.is_test {
                return false;
            }
            if sym.lang_code != caller_lang
                && !(is_js_ts_family(sym.lang_code) && is_js_ts_family(caller_lang))
            {
                return false;
            }
            kind_compatible(eref.edge_kind, sym.kind)
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn pick_best_candidate(
    idx: &WorkspaceIndex<'_>,
    cands: &[NodeId],
    edge_kind: EdgeKind,
    caller_lang: u8,
    from_nid: NodeId,
) -> Option<NodeId> {
    let filtered: Vec<NodeId> = cands
        .iter()
        .copied()
        .filter(|&nid| {
            (nid != from_nid || edge_kind == EdgeKind::Calls)
                && idx
                    .node_by_id
                    .get(&nid)
                    .is_some_and(|s| kind_compatible(edge_kind, s.kind))
        })
        .collect();
    let pool = if filtered.is_empty() { cands } else { &filtered };
    if pool.is_empty() {
        return None;
    }
    if pool.len() == 1 {
        return Some(pool[0]);
    }
    // Prefer exported + same language deterministically.
    let mut scored: Vec<(u8, NodeId)> = pool
        .iter()
        .copied()
        .map(|nid| {
            let mut score = 0u8;
            if let Some(s) = idx.node_by_id.get(&nid) {
                if s.is_exported {
                    score += 4;
                }
                if s.lang_code == caller_lang {
                    score += 2;
                }
                if kind_compatible(edge_kind, s.kind) {
                    score += 1;
                }
            }
            (score, nid)
        })
        .collect();
    let sort_key = |nid: NodeId| {
        idx.node_by_id
            .get(&nid)
            .map(|s| {
                (
                    idx.path_by_file.get(&s.file_id).copied().unwrap_or(""),
                    s.start_line,
                    s.qualified_name.as_str(),
                    nid,
                )
            })
            .unwrap_or(("", u32::MAX, "", nid))
    };
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| sort_key(a.1).cmp(&sort_key(b.1))));
    scored.first().map(|(_, nid)| *nid)
}

/// `true` when a type edge can end at `nid`. A variant is not a type, and only code that names its
/// enum can build one (`Edit::Rename { .. }`). A Rust `impl` names a trait, and `Default` or `Drop`
/// is the one of the standard library unless the file defines or imports another trait of that name.
fn is_type_target(
    idx: &WorkspaceIndex<'_>,
    file: &ResolvedFileInput,
    bindings: Option<&FileImportBindings>,
    eref: &ExtractedRef,
    nid: NodeId,
) -> bool {
    let Some(sym) = idx.node_by_id.get(&nid) else {
        return false;
    };
    let is_imported = || {
        bindings
            .and_then(|b| b.named_bindings.get(&sym.name))
            .is_some_and(|bound| bound.contains(&nid))
    };
    if sym.kind == NodeKind::EnumMember {
        if !matches!(
            eref.edge_kind,
            EdgeKind::Instantiates | EdgeKind::References | EdgeKind::Calls
        ) {
            return false;
        }
        let names_enum = |owner: &str| {
            file.file_facts.import_bindings.iter().any(|b| b.local == owner)
                || file.refs.iter().any(|r| {
                    r.target_name == owner
                        || r.receiver.as_deref().and_then(receiver_tail) == Some(owner)
                })
        };
        let enum_owner = owner_name_from_qname(&sym.qualified_name, &sym.name);
        if let Some(recv_tail) = eref.receiver.as_deref().and_then(receiver_tail) {
            let unaliased = exported_name(&file.file_facts.import_bindings, recv_tail);
            return enum_owner.is_some_and(|o| o == recv_tail || o == unaliased)
                && (sym.file_id == file.file_id
                    || is_imported()
                    || names_enum(recv_tail)
                    || names_enum(unaliased));
        }
        return sym.file_id == file.file_id
            || is_imported()
            || (eref.edge_kind == EdgeKind::Instantiates
                && enum_owner.is_some_and(names_enum));
    }
    let is_supertype = matches!(eref.edge_kind, EdgeKind::Extends | EdgeKind::Implements);
    if !is_supertype
        && !matches!(
            eref.edge_kind,
            EdgeKind::TypeOf | EdgeKind::Instantiates | EdgeKind::Returns
        )
    {
        return true;
    }
    if !kind_compatible(eref.edge_kind, sym.kind) {
        return false;
    }
    if !is_supertype || file.language != "rust" {
        return true;
    }
    matches!(sym.kind, NodeKind::Trait | NodeKind::Interface)
        && (!is_rust_std_trait(&sym.name) || sym.file_id == file.file_id || is_imported())
}

fn is_rust_std_trait(name: &str) -> bool {
    matches!(
        name,
        "AsMut"
            | "AsRef"
            | "Clone"
            | "Copy"
            | "Debug"
            | "Default"
            | "Deref"
            | "DerefMut"
            | "Deserialize"
            | "Display"
            | "Drop"
            | "Eq"
            | "Error"
            | "From"
            | "FromIterator"
            | "FromStr"
            | "Hash"
            | "Into"
            | "IntoIterator"
            | "Iterator"
            | "Ord"
            | "PartialEq"
            | "PartialOrd"
            | "Send"
            | "Serialize"
            | "Sync"
            | "TryFrom"
            | "TryInto"
    )
}

fn pick_type_candidate(
    idx: &WorkspaceIndex<'_>,
    cands: &[NodeId],
    caller_lang: u8,
) -> Option<NodeId> {
    let allow_alias = is_js_ts_family(caller_lang);
    let mut types: Vec<NodeId> = cands
        .iter()
        .copied()
        .filter(|&nid| {
            idx.node_by_id.get(&nid).is_some_and(|s| {
                (is_type_node_kind(s.kind) || (allow_alias && s.kind == NodeKind::TypeAlias))
                    && shares_types(s.lang_code, caller_lang)
            })
        })
        .collect();
    if types.is_empty() {
        return None;
    }
    types.sort_by(|&a, &b| {
        let sa = idx.node_by_id.get(&a);
        let sb = idx.node_by_id.get(&b);
        let ka = sa.map(|s| {
            (
                s.kind == NodeKind::TypeAlias,
                s.lang_code != caller_lang,
                !s.is_exported,
                s.qualified_name.as_str(),
            )
        });
        let kb = sb.map(|s| {
            (
                s.kind == NodeKind::TypeAlias,
                s.lang_code != caller_lang,
                !s.is_exported,
                s.qualified_name.as_str(),
            )
        });
        ka.cmp(&kb).then_with(|| a.cmp(&b))
    });
    types.first().copied()
}

/// Like [`pick_type_candidate`], but returns `None` when two or more distinct files tie at the
/// highest `(!same_lang, !exported)` priority tier so unimported lookups never depend on `NodeId`.
fn pick_unique_type_candidate(
    idx: &WorkspaceIndex<'_>,
    cands: &[NodeId],
    caller_lang: u8,
    caller_is_test: bool,
) -> Option<NodeId> {
    let allow_alias = is_js_ts_family(caller_lang);
    let mut types: Vec<NodeId> = cands
        .iter()
        .copied()
        .filter(|&nid| {
            idx.node_by_id.get(&nid).is_some_and(|s| {
                (is_type_node_kind(s.kind) || (allow_alias && s.kind == NodeKind::TypeAlias))
                    && shares_types(s.lang_code, caller_lang)
                    && (caller_is_test || !s.is_test)
            })
        })
        .collect();
    if types.is_empty() {
        return None;
    }
    if types.iter().any(|nid| {
        idx.node_by_id
            .get(nid)
            .is_some_and(|s| s.lang_code == caller_lang)
    }) {
        types.retain(|nid| {
            idx.node_by_id
                .get(nid)
                .is_some_and(|s| s.lang_code == caller_lang)
        });
    }
    if types.iter().any(|nid| {
        idx.node_by_id.get(nid).is_some_and(|s| s.is_exported)
    }) {
        types.retain(|nid| {
            idx.node_by_id.get(nid).is_some_and(|s| s.is_exported)
        });
    }
    let distinct_files: HashSet<FileId> = types
        .iter()
        .filter_map(|nid| idx.node_by_id.get(nid).map(|s| s.file_id))
        .collect();
    if distinct_files.len() > 1 {
        return None;
    }
    pick_type_candidate(idx, &types, caller_lang)
}

fn kind_compatible(edge_kind: EdgeKind, node_kind: NodeKind) -> bool {
    match edge_kind {
        EdgeKind::Calls => matches!(
            node_kind,
            NodeKind::Function
                | NodeKind::Method
                | NodeKind::Class
                | NodeKind::Struct
                | NodeKind::Component
                | NodeKind::Route
                | NodeKind::Variable
                | NodeKind::Constant
        ),
        EdgeKind::Extends | EdgeKind::Implements => {
            is_type_node_kind(node_kind) || node_kind == NodeKind::TypeAlias
        }
        EdgeKind::Instantiates => {
            is_type_node_kind(node_kind) || node_kind == NodeKind::EnumMember
        }
        EdgeKind::TypeOf | EdgeKind::Returns => {
            is_type_node_kind(node_kind)
                || matches!(node_kind, NodeKind::TypeAlias | NodeKind::Union)
        }
        _ => node_kind != NodeKind::File,
    }
}

pub(crate) const fn is_type_node_kind(kind: NodeKind) -> bool {
    matches!(
        kind,
        NodeKind::Class
            | NodeKind::Struct
            | NodeKind::Interface
            | NodeKind::Trait
            | NodeKind::Protocol
            | NodeKind::Enum
    )
}

/// Extract a concrete return type identifier from a function/method signature
/// (`function mk(): Impl`, `fn mk() -> Result<Impl, Err>`, `def mk() -> Impl`,
/// `async function mk(): Promise<Impl>`).
fn parse_return_type_from_signature(sig: &str) -> Option<String> {
    // Find the closing `)` of the parameter list.
    let close_paren = sig.rfind(')')?;
    let after = sig[close_paren + 1..].trim();
    let raw_ret = after
        .strip_prefix("->")
        .or_else(|| after.strip_prefix(':'))
        .map(str::trim)?;
    let raw_ret = raw_ret
        .split(['{', ';', '='])
        .next()
        .unwrap_or(raw_ret)
        .trim();
    if raw_ret.is_empty() {
        return None;
    }
    // Unwrap common generic wrapper types (`Promise<T>`, `Option<T>`, `Result<T, E>`, `Arc<T>`, `Box<T>`).
    let mut cur = raw_ret;
    for _ in 0..3 {
        let trimmed = cur
            .trim()
            .trim_start_matches('&')
            .trim_start_matches("mut ")
            .trim();
        if let Some((outer, rest)) = trimmed.split_once('<')
            && matches!(
                outer.trim().rsplit(['.', ':']).next().unwrap_or(""),
                "Promise" | "Option" | "Result" | "Box" | "Arc" | "Rc" | "Vec" | "Array" | "Readonly" | "Partial" | "Required" | "Awaited"
            )
        {
            let inner = rest.trim_end_matches('>').split(',').next().unwrap_or("").trim();
            if !inner.is_empty() {
                cur = inner;
                continue;
            }
        }
        cur = trimmed;
        break;
    }
    let head = cur
        .split(['<', '|', '&', '[', ' ', '\t', '\n'])
        .next()?
        .trim();
    let leaf = head.rsplit(['.', ':']).next().unwrap_or(head).trim();
    (!leaf.is_empty()
        && leaf.starts_with(|c: char| c.is_ascii_uppercase())
        && leaf.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$'))
    .then(|| leaf.to_owned())
}

fn is_abstract_interface_kind(idx: &WorkspaceIndex<'_>, nid: NodeId) -> bool {
    idx.node_by_id.get(&nid).is_some_and(|s| {
        matches!(
            s.kind,
            NodeKind::Interface | NodeKind::Trait | NodeKind::Protocol
        )
    })
}

/// `true` when an HTTP/RPC route declared in `route_lang` can bind an in-process handler symbol
/// implemented in `handler_lang` (same language/family, or declarative config -> any code language).
pub(crate) fn route_handler_languages_compatible(route_lang: u8, handler_lang: u8) -> bool {
    if shares_types(route_lang, handler_lang) {
        return true;
    }
    matches!(
        crate::language_name(route_lang),
        "yaml" | "json" | "toml" | "xml" | "html" | "markdown" | "unknown"
    )
}

/// `true` when code in one language can use a type declared in the other.
pub(crate) fn shares_types(a: u8, b: u8) -> bool {
    let family = |code: u8| match crate::language_name(code) {
        "java" | "kotlin" | "scala" | "mybatis" => 1,
        "c" | "cpp" | "objc" | "objcpp" | "swift" => 2,
        "arkts" => 3,
        _ if is_js_ts_family(code) => 3,
        "csharp" | "vbnet" | "razor" => 4,
        "pascal" | "dfm" => 5,
        "cfml" | "cfscript" | "cfquery" => 6,
        "lua" | "luau" => 7,
        _ => 0,
    };
    a == b || (family(a) != 0 && family(a) == family(b))
}

pub(crate) fn is_js_ts_family(lang_code: u8) -> bool {
    lang_code == language_to_u8("typescript")
        || lang_code == language_to_u8("tsx")
        || lang_code == language_to_u8("javascript")
        || lang_code == language_to_u8("jsx")
        || lang_code == language_to_u8("svelte")
        || lang_code == language_to_u8("vue")
        || lang_code == language_to_u8("astro")
}

fn full_ref_name(eref: &ExtractedRef) -> String {
    match eref.receiver.as_deref() {
        Some(recv) => format!("{recv}.{}", eref.target_name),
        None => eref.target_name.clone(),
    }
}

pub(crate) fn owner_name_from_qname<'a>(qname: &'a str, name: &str) -> Option<&'a str> {
    for sep in ["::", "."] {
        if let Some(prefix) = qname.strip_suffix(name).and_then(|p| p.strip_suffix(sep)) {
            let owner = prefix.rsplit([sep.chars().next().unwrap(), '/']).next()?;
            if !owner.is_empty() {
                return Some(owner);
            }
        }
    }
    None
}

/// Names under which code can refer to a file as a whole: its stem and its folder.
pub(crate) fn path_container_names(rel_path: &str) -> impl Iterator<Item = &str> {
    let stem = rel_path.rsplit('/').next().and_then(|f| f.split('.').next());
    let folder = parent_posix_dir(rel_path).rsplit('/').next();
    stem.into_iter().chain(folder).filter(|n| !n.is_empty())
}

pub(crate) fn parent_posix_dir(rel_path: &str) -> &str {
    match rel_path.rsplit_once('/') {
        Some((dir, _)) => dir,
        None => "",
    }
}

pub(crate) fn join_prefix(prefix: &str, suffix: &str) -> String {
    let p = prefix.trim_matches('/');
    let s = suffix.trim_matches('/');
    if p.is_empty() {
        s.to_owned()
    } else if s.is_empty() {
        p.to_owned()
    } else {
        format!("{p}/{s}")
    }
}

pub(crate) fn normalize_posix_join(base_dir: &str, rel: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    if !base_dir.is_empty() {
        for seg in base_dir.split('/') {
            if !seg.is_empty() {
                parts.push(seg);
            }
        }
    }
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

fn package_root_for<'a>(idx: &'a WorkspaceIndex<'a>, pkg_id: PackageId) -> &'a str {
    idx.packages
        .iter()
        .find(|p| p.id == pkg_id)
        .map_or("", |p| p.root_path.as_str())
}

pub(crate) fn is_barrel_file(rel_path: &str) -> bool {
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    matches!(
        file_name,
        "index.ts"
            | "index.tsx"
            | "index.js"
            | "index.jsx"
            | "lib.rs"
            | "mod.rs"
            | "__init__.py"
    )
}

/// `true` when the whole file is test code.
///
/// A Rust source file with an inline `#[cfg(test)]` module is not: its test symbols carry
/// their own flag, and the production symbols next to them stay visible.
pub(crate) fn is_test_file(rel_path: &str, nodes: &[AllocatedSymbol]) -> bool {
    is_test_rel_path(rel_path) || nodes.iter().any(|n| n.kind == NodeKind::File && n.is_test)
}

pub(crate) fn is_test_rel_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.contains("/__tests__/")
        || lower.starts_with("__tests__/")
        || lower.contains("/tests/")
        || lower.starts_with("tests/")
        || lower.contains("/test/")
        || lower.starts_with("test/")
        || lower.ends_with(".test.ts")
        || lower.ends_with(".test.tsx")
        || lower.ends_with(".test.js")
        || lower.ends_with(".spec.ts")
        || lower.ends_with(".spec.tsx")
        || lower.ends_with(".spec.js")
        || lower.ends_with("_test.go")
        || lower.ends_with("_test.rs")
        || lower.ends_with("_test.py")
        || lower
            .rsplit('/')
            .next()
            .is_some_and(|f| f.starts_with("test_") && f.ends_with(".py"))
}

fn module_tail_segment(spec: &str) -> Option<&str> {
    let clean = spec.trim().trim_matches('"').trim_matches('\'');
    let last = clean.rsplit(['/', ':', '.']).next()?;
    let stem = last
        .strip_suffix(".ts")
        .or_else(|| last.strip_suffix(".js"))
        .or_else(|| last.strip_suffix(".py"))
        .or_else(|| last.strip_suffix(".rs"))
        .unwrap_or(last);
    if stem.is_empty() || stem == "index" {
        None
    } else {
        Some(stem)
    }
}

fn split_import_alias(raw: &str) -> (&str, &str) {
    if let Some((orig, alias)) = raw.split_once(" as ") {
        (orig.trim(), alias.trim())
    } else {
        let t = raw.trim();
        (t, t)
    }
}

pub(crate) fn split_last_path_symbol(spec: &str) -> Option<(&str, &str)> {
    for sep in ["::", "."] {
        if let Some((prefix, tail)) = spec.rsplit_once(sep)
            && !prefix.is_empty()
            && !tail.is_empty()
            && !tail.contains('/')
        {
            return Some((prefix, tail));
        }
    }
    None
}

fn is_pascal_type_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_uppercase()
        && name.len() >= 2
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && name.chars().any(|c| c.is_ascii_lowercase())
}

fn is_type_annotation_ident(name: &str, generic_params: &HashSet<&str>) -> bool {
    if name.is_empty() || name == "Self" || generic_params.contains(name) {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_uppercase() && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn generic_type_params_before_paren(sig: &str, open: usize) -> HashSet<&str> {
    let mut out = HashSet::new();
    let prefix = &sig[..open];
    let Some(lt) = prefix.find('<') else {
        return out;
    };
    let Some(gt) = prefix.rfind('>') else {
        return out;
    };
    if gt <= lt {
        return out;
    }
    for part in prefix[lt + 1..gt].split(',') {
        let ident = part
            .trim()
            .split([':', '=', ' '])
            .next()
            .unwrap_or("")
            .trim();
        if !ident.is_empty() {
            out.insert(ident);
        }
    }
    out
}

fn parse_param_types_with_field_flags(sig: &str) -> Vec<(String, String, bool)> {
    let Some(open) = sig.find('(') else {
        return Vec::new();
    };
    let Some(close) = sig[open..].find(')').map(|i| open + i) else {
        return Vec::new();
    };
    let generic_params = generic_type_params_before_paren(sig, open);
    let inner = &sig[open + 1..close];
    let mut out = Vec::new();
    for raw_param in inner.split(',') {
        let p = raw_param.trim();
        if p.is_empty() || p == "self" || p == "&self" || p == "&mut self" || p == "this" {
            continue;
        }
        // `name: Type` (TS, Rust, Python, Kotlin, Swift)
        if let Some((lhs, rhs)) = p.split_once(':') {
            let lhs_tokens: Vec<&str> = lhs.split_whitespace().collect();
            let is_field_prop = lhs_tokens.iter().any(|tok| {
                matches!(*tok, "private" | "public" | "protected" | "readonly")
            });
            let name = lhs.trim().trim_end_matches('?').split_whitespace().last();
            let ty = extract_core_type_ident(rhs);
            if let (Some(n), Some(t)) = (name, ty)
                && is_type_annotation_ident(t, &generic_params)
            {
                out.push((n.to_owned(), t.to_owned(), is_field_prop));
            }
            continue;
        }
        // `name *Type` (Go) or `[modifiers] Type name` (Java, C#, C++)
        let tokens: Vec<&str> = p
            .split_whitespace()
            .filter(|tok| {
                !tok.starts_with('@')
                    && !matches!(
                        *tok,
                        "final" | "const" | "readonly" | "in" | "out" | "ref" | "params"
                    )
            })
            .collect();
        if tokens.len() >= 2 {
            let t0 = extract_core_type_ident(tokens[tokens.len() - 2]);
            let t1 = extract_core_type_ident(tokens[tokens.len() - 1]);
            if let (Some(ty), Some(name)) = (t0, t1)
                && is_type_annotation_ident(ty, &generic_params)
                && !is_type_annotation_ident(name, &generic_params)
            {
                out.push((name.to_owned(), ty.to_owned(), false));
            } else if let (Some(name), Some(ty)) = (t0, t1)
                && is_type_annotation_ident(ty, &generic_params)
                && !is_type_annotation_ident(name, &generic_params)
            {
                out.push((name.to_owned(), ty.to_owned(), false));
            }
        }
    }
    out
}

#[cfg(test)]
fn parse_param_types_from_signature(sig: &str) -> Vec<(String, String)> {
    parse_param_types_with_field_flags(sig)
        .into_iter()
        .map(|(n, t, _)| (n, t))
        .collect()
}

fn parse_type_annotation_from_decl(sig: &str) -> Option<String> {
    let empty = HashSet::new();
    if let Some((_, rhs)) = sig.split_once(':') {
        let ty = extract_core_type_ident(rhs)?;
        return is_type_annotation_ident(ty, &empty).then(|| ty.to_owned());
    }
    // Java / C# / C++ field declaration without `:` (`private final D d = new D();` or `D d;`).
    let lhs = sig.split('=').next().unwrap_or(sig).trim().trim_end_matches(';');
    let toks: Vec<&str> = lhs
        .split_whitespace()
        .filter(|tok| {
            !tok.starts_with('@')
                && !matches!(
                    *tok,
                    "public"
                        | "private"
                        | "protected"
                        | "internal"
                        | "static"
                        | "final"
                        | "readonly"
                        | "volatile"
                        | "transient"
                        | "const"
                )
        })
        .collect();
    if toks.len() >= 2 {
        let ty = extract_core_type_ident(toks[toks.len() - 2])?;
        return is_type_annotation_ident(ty, &empty).then(|| ty.to_owned());
    }
    None
}

/// Head type name of a declaration, seen through references and Rust smart pointers.
fn extract_core_type_ident(raw: &str) -> Option<&str> {
    let mut rest = raw.trim();
    loop {
        let before = rest;
        rest = rest.trim_start_matches(['&', '*', ' ']);
        for prefix in ["mut ", "dyn ", "impl ", "Arc<", "Rc<", "Box<", "[]"] {
            rest = rest.strip_prefix(prefix).unwrap_or(rest);
        }
        // Rust lifetime (`&'a Engine`).
        if let Some(lifetime) = rest.strip_prefix('\'')
            && let Some((name, tail)) = lifetime.split_once(' ')
            && name.chars().all(|c| c.is_alphanumeric() || c == '_')
        {
            rest = tail;
        }
        if rest == before {
            break;
        }
    }
    // `Item[]` is an array: its methods are not the methods of `Item`.
    if rest.contains("[]") {
        return None;
    }
    let cleaned = rest
        .split(['<', '>', '[', '|', '=', ',', ')', ' '])
        .next()?
        .trim();
    let tail = cleaned.rsplit([':', '.']).next().unwrap_or(cleaned);
    if tail.is_empty() { None } else { Some(tail) }
}

// ============================================================================
// Manifest Dependency Collectors (Pass 4)
// ============================================================================

fn collect_package_json_deps(path: &Path, deps: &mut DependencySet) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return;
    };
    for key in ["dependencies", "devDependencies", "peerDependencies"] {
        if let Some(obj) = val.get(key).and_then(|v| v.as_object()) {
            for dep_name in obj.keys() {
                deps.add_dep(dep_name);
            }
        }
    }
}

fn collect_cargo_toml_deps(path: &Path, deps: &mut DependencySet) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let Ok(val) = toml::from_str::<toml::Value>(&raw) else {
        return;
    };
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(tbl) = val.get(section).and_then(|v| v.as_table()) {
            for dep_name in tbl.keys() {
                deps.add_dep(dep_name);
            }
        }
    }
    if let Some(tbl) = val
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(|v| v.as_table())
    {
        for dep_name in tbl.keys() {
            deps.add_dep(dep_name);
        }
    }
}

fn collect_go_mod_deps(path: &Path, deps: &mut DependencySet) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with("module ")
            || trimmed.starts_with("go ")
            || trimmed == ")"
        {
            continue;
        }
        let body = trimmed.strip_prefix("require ").unwrap_or(trimmed).trim();
        if body == "(" {
            continue;
        }
        if let Some(module_path) = body.split_whitespace().next()
            && module_path.contains('.')
        {
            deps.add_dep(module_path);
        }
    }
}

fn collect_pyproject_deps(path: &Path, deps: &mut DependencySet) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let Ok(val) = toml::from_str::<toml::Value>(&raw) else {
        return;
    };
    if let Some(arr) = val
        .get("project")
        .and_then(|p| p.get("dependencies"))
        .and_then(|v| v.as_array())
    {
        for item in arr {
            if let Some(s) = item.as_str() {
                add_python_req_name(s, deps);
            }
        }
    }
    if let Some(tbl) = val
        .get("tool")
        .and_then(|t| t.get("poetry"))
        .and_then(|p| p.get("dependencies"))
        .and_then(|v| v.as_table())
    {
        for dep_name in tbl.keys() {
            deps.add_dep(dep_name);
        }
    }
}

fn collect_requirements_deps(path: &Path, deps: &mut DependencySet) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('-') {
            continue;
        }
        add_python_req_name(trimmed, deps);
    }
}

fn add_python_req_name(spec: &str, deps: &mut DependencySet) {
    let name = spec
        .split(['=', '>', '<', '~', '!', '[', ';', ' '])
        .next()
        .unwrap_or("")
        .trim();
    if !name.is_empty() {
        deps.add_dep(name);
    }
}

// ============================================================================
// Pass 0 Keyword & Primitive Tables
// ============================================================================

/// Lightweight path-only import resolver used by the O(dirty) snapshot slicer so incremental
/// early-cutoff sync and worktree overlays discover exact imported `FileId`s without loading
/// untouched files' symbols from SQLite.
pub(crate) struct PathOnlyIndex<'a> {
    pub(crate) packages: &'a [DiscoveredPackage],
    pub(crate) ts_aliases: WorkspaceTsAliases,
    pub(crate) pkg_by_name: HashMap<String, PackageId>,
    pub(crate) file_by_path: HashMap<String, FileId>,
    pub(crate) file_by_stem: HashMap<String, FileId>,
    pub(crate) files_by_dir: HashMap<String, Vec<FileId>>,
    pub(crate) test_files: HashSet<FileId>,
}

impl<'a> PathOnlyIndex<'a> {
    pub(crate) fn build(
        repo_root: &Path,
        packages: &'a [DiscoveredPackage],
        files: impl Iterator<Item = (FileId, &'a str)>,
    ) -> Self {
        let mut pkg_by_name = HashMap::new();
        for pkg in packages {
            pkg_by_name.insert(pkg.name.clone(), pkg.id);
            pkg_by_name.insert(pkg.name.replace('-', "_"), pkg.id);
        }
        let mut file_by_path = HashMap::new();
        let mut stem_best: HashMap<String, (u8, &'a str, FileId)> = HashMap::new();
        let mut files_by_dir: HashMap<String, Vec<FileId>> = HashMap::new();
        let mut test_files = HashSet::new();
        let mut all_rel_paths: Vec<&'a str> = Vec::new();
        for (fid, rel_path) in files {
            all_rel_paths.push(rel_path);
            file_by_path.insert(rel_path.to_owned(), fid);
            register_file_stems(rel_path, fid, &mut stem_best);
            if is_test_rel_path(rel_path) {
                test_files.insert(fid);
            }
            files_by_dir
                .entry(parent_posix_dir(rel_path).to_owned())
                .or_default()
                .push(fid);
        }
        let file_by_stem: HashMap<String, FileId> = stem_best
            .into_iter()
            .map(|(k, (_, _, fid))| (k, fid))
            .collect();
        let ts_aliases = WorkspaceTsAliases::load(repo_root, packages, all_rel_paths.into_iter());
        Self {
            packages,
            ts_aliases,
            pkg_by_name,
            file_by_path,
            file_by_stem,
            files_by_dir,
            test_files,
        }
    }

    pub(crate) fn resolve_specifier(
        &self,
        caller_rel_path: &str,
        caller_language: &str,
        caller_pkg_id: PackageId,
        raw_spec: &str,
    ) -> Option<Vec<FileId>> {
        let spec = clean_specifier(raw_spec);
        if spec.is_empty() {
            return None;
        }
        let caller_dir = parent_posix_dir(caller_rel_path);
        let pkg_root = self
            .packages
            .iter()
            .find(|p| p.id == caller_pkg_id)
            .map_or("", |p| p.root_path.as_str());

        if spec.starts_with("./") || spec.starts_with("../") {
            let joined = normalize_posix_join(caller_dir, spec)?;
            if let Some(fids) = self.probe(&joined, caller_language) {
                return Some(fids);
            }
        }

        if matches!(
            caller_language,
            "typescript" | "tsx" | "javascript" | "jsx" | "svelte" | "vue" | "astro"
        ) {
            for candidate in self
                .ts_aliases
                .expand_candidates(spec, caller_rel_path, pkg_root)
            {
                if let Some(fids) = self.probe(&candidate, caller_language) {
                    return Some(fids);
                }
            }
        }

        if caller_language == "python" && spec.starts_with('.') {
            let dot_count = spec.bytes().take_while(|&b| b == b'.').count();
            let rest = &spec[dot_count..];
            let mut base = caller_dir.to_owned();
            for _ in 1..dot_count {
                base = parent_posix_dir(&base).to_owned();
            }
            let rel = rest.replace('.', "/");
            let joined = if rel.is_empty() {
                base
            } else if base.is_empty() {
                rel
            } else {
                format!("{base}/{rel}")
            };
            if let Some(fids) = self.probe(&joined, caller_language) {
                return Some(fids);
            }
        }

        if caller_language == "rust" || spec.contains("::") {
            if let Some(path) = RustPath::parse(spec, caller_rel_path, pkg_root) {
                if let Some(fids) = path
                    .candidates()
                    .iter()
                    .find_map(|c| self.probe(c, caller_language))
                {
                    return Some(fids);
                }
            } else if let Some((crate_name, rest)) = spec.split_once("::")
                && let Some(&target_pkg) = self.pkg_by_name.get(crate_name)
            {
                let troot = self
                    .packages
                    .iter()
                    .find(|p| p.id == target_pkg)
                    .map_or("", |p| p.root_path.as_str());
                let rel_path = rest.replace("::", "/");
                for base in [join_prefix(troot, "src"), troot.to_owned()] {
                    let candidate = join_prefix(&base, &rel_path);
                    if let Some(fids) = self.probe(&candidate, caller_language) {
                        return Some(fids);
                    }
                }
            }
        }

        for pkg in self.packages {
            if pkg.name.is_empty() {
                continue;
            }
            if spec == pkg.name {
                for entry in [
                    join_prefix(&pkg.root_path, "src/index"),
                    join_prefix(&pkg.root_path, "src/lib"),
                    join_prefix(&pkg.root_path, "index"),
                    join_prefix(&pkg.root_path, "lib"),
                    pkg.root_path.clone(),
                ] {
                    if let Some(fids) = self.probe(&entry, caller_language) {
                        return Some(fids);
                    }
                }
            } else if let Some(sub) = spec
                .strip_prefix(&pkg.name)
                .and_then(|s| s.strip_prefix('/'))
            {
                for base in [join_prefix(&pkg.root_path, "src"), pkg.root_path.clone()] {
                    let candidate = join_prefix(&base, sub);
                    if let Some(fids) = self.probe(&candidate, caller_language) {
                        return Some(fids);
                    }
                }
            }
        }

        if caller_language == "go" && spec.contains('/') {
            let mut matched = Vec::new();
            for (dir, fids) in &self.files_by_dir {
                if !dir.is_empty()
                    && (spec == dir
                        || (spec.len() > dir.len()
                            && spec.ends_with(dir.as_str())
                            && spec.as_bytes()[spec.len() - dir.len() - 1] == b'/'))
                {
                    for &fid in fids {
                        if !self.test_files.contains(&fid) {
                            matched.push(fid);
                        }
                    }
                }
            }
            if !matched.is_empty() {
                matched.sort();
                matched.dedup();
                return Some(matched);
            }
        }

        if caller_language == "python" && !spec.starts_with('.') && !spec.contains('/') {
            let slashed = spec.replace('.', "/");
            let mut dir = caller_dir;
            loop {
                for base in [dir.to_owned(), join_prefix(dir, "src")] {
                    let candidate = join_prefix(&base, &slashed);
                    if let Some(fids) = self.probe(&candidate, caller_language) {
                        return Some(fids);
                    }
                }
                if dir.is_empty() {
                    break;
                }
                dir = parent_posix_dir(dir);
            }
        }

        if spec.contains('.') && !spec.contains('/') && !spec.starts_with('.') {
            let slashed = spec.replace('.', "/");
            if let Some(fids) = self.probe(&slashed, caller_language) {
                return Some(fids);
            }
            for base in [
                join_prefix(pkg_root, "src"),
                join_prefix(pkg_root, "src/main/java"),
                pkg_root.to_owned(),
            ] {
                let candidate = join_prefix(&base, &slashed);
                if let Some(fids) = self.probe(&candidate, caller_language) {
                    return Some(fids);
                }
            }
        }

        self.probe(spec, caller_language)
    }

    fn probe(&self, base: &str, caller_language: &str) -> Option<Vec<FileId>> {
        let trimmed = base.trim_start_matches("./").trim_end_matches('/');
        if trimmed.is_empty() {
            return None;
        }
        if let Some(&fid) = self.file_by_path.get(trimmed) {
            return Some(vec![fid]);
        }
        if let Some(&fid) = self.file_by_stem.get(trimmed) {
            return Some(vec![fid]);
        }
        if let Some(stem) = trimmed.strip_suffix(".js") {
            if let Some(&fid) = self.file_by_stem.get(stem) {
                return Some(vec![fid]);
            }
        } else if let Some(stem) = trimmed.strip_suffix(".jsx")
            && let Some(&fid) = self.file_by_stem.get(stem)
        {
            return Some(vec![fid]);
        }
        if caller_language == "go"
            && let Some(dir_files) = self.files_by_dir.get(trimmed)
        {
            let non_test: Vec<FileId> = dir_files
                .iter()
                .copied()
                .filter(|fid| !self.test_files.contains(fid))
                .collect();
            if !non_test.is_empty() {
                return Some(non_test);
            }
        }
        None
    }
}

/// Words that no symbol of `language` can have as its name.
pub(crate) fn is_language_keyword(name: &str, language: &str) -> bool {
    match language {
        "rust" => matches!(
            name,
            "Self" | "abstract" | "as" | "async" | "await" | "become" | "box" | "break" | "const"
                | "continue" | "crate" | "do" | "dyn" | "else" | "enum" | "extern" | "false"
                | "final" | "fn" | "for" | "if" | "impl" | "in" | "let" | "loop" | "macro" | "match"
                | "mod" | "move" | "mut" | "override" | "priv" | "pub" | "ref" | "return" | "self"
                | "static" | "struct" | "super" | "trait" | "true" | "try" | "type" | "typeof"
                | "unsafe" | "unsized" | "use" | "virtual" | "where" | "while" | "yield"
        ),
        "go" => matches!(
            name,
            "break" | "case" | "chan" | "const" | "continue" | "default" | "defer" | "else"
                | "fallthrough" | "false" | "for" | "func" | "go" | "goto" | "if" | "import"
                | "interface" | "map" | "nil" | "package" | "range" | "return" | "select" | "struct"
                | "switch" | "true" | "type" | "var"
        ),
        "python" => matches!(
            name,
            "False" | "None" | "True" | "and" | "as" | "assert" | "async" | "await" | "break"
                | "class" | "continue" | "def" | "del" | "elif" | "else" | "except" | "finally"
                | "for" | "from" | "global" | "if" | "import" | "in" | "is" | "lambda" | "nonlocal"
                | "not" | "or" | "pass" | "raise" | "return" | "self" | "super" | "try" | "while"
                | "with" | "yield"
        ),
        "typescript" | "tsx" | "javascript" | "jsx" | "svelte" | "vue" | "astro" => matches!(
            name,
            "Infinity" | "NaN" | "await" | "break" | "case" | "catch" | "class" | "const"
                | "continue" | "debugger" | "default" | "delete" | "do" | "else" | "enum" | "export"
                | "extends" | "false" | "finally" | "for" | "function" | "if" | "import" | "in"
                | "instanceof" | "interface" | "let" | "new" | "null" | "package" | "private"
                | "protected" | "public" | "return" | "static" | "super" | "switch" | "this"
                | "throw" | "true" | "try" | "typeof" | "undefined" | "var" | "void" | "while"
                | "with" | "yield"
        ),
        // The words that the other languages have in common.
        _ => matches!(
            name,
            "NaN" | "None" | "Self" | "and" | "as" | "assert" | "async" | "await" | "break" | "case"
                | "catch" | "class" | "const" | "continue" | "default" | "delete" | "do" | "else"
                | "enum" | "except" | "export" | "extern" | "false" | "finally" | "for" | "from"
                | "func" | "function" | "goto" | "if" | "import" | "in" | "instanceof" | "interface"
                | "is" | "let" | "match" | "new" | "nil" | "not" | "null" | "of" | "or" | "package"
                | "private" | "protected" | "pub" | "public" | "raise" | "return" | "self" | "sizeof"
                | "static" | "struct" | "super" | "switch" | "this" | "throw" | "trait" | "true"
                | "try" | "type" | "typeof" | "undefined" | "unsafe" | "use" | "var" | "where"
                | "while" | "with" | "yield"
        ) || match language {
            "ruby" => matches!(name, "def" | "elsif" | "end" | "module" | "unless" | "until"),
            "scala" => matches!(name, "def" | "object" | "val"),
            "swift" => matches!(name, "defer" | "guard" | "inout"),
            "php" => matches!(name, "fn" | "global"),
            _ => false,
        },
    }
}

fn is_primitive_type(name: &str) -> bool {
    matches!(
        name,
        "bool"
            | "boolean"
            | "byte"
            | "char"
            | "short"
            | "int"
            | "long"
            | "float"
            | "double"
            | "string"
            | "str"
            | "number"
            | "any"
            | "unknown"
            | "never"
            | "object"
            | "symbol"
            | "bigint"
            | "void"
            | "unit"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "f32"
            | "f64"
            | "int8"
            | "int16"
            | "int32"
            | "int64"
            | "uint"
            | "uint8"
            | "uint16"
            | "uint32"
            | "uint64"
            | "uintptr"
            | "float32"
            | "float64"
            | "rune"
            | "complex64"
            | "complex128"
            | "bytes"
            | "dict"
            | "list"
            | "tuple"
            | "set"
    )
}

/// Extract plain parameter names from a Python function/method signature
/// (e.g. `(self, client: TestClient, svc = None)` -> `["client", "svc"]`).
fn extract_py_param_names(sig: &str) -> Vec<String> {
    let Some(open) = sig.find('(') else {
        return Vec::new();
    };
    let mut depth = 0usize;
    let mut close = None;
    for (i, ch) in sig[open..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(close) = close else {
        return Vec::new();
    };
    let inner = sig[open + 1..close].trim();
    if inner.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut nesting = 0usize;
    for ch in inner.chars() {
        match ch {
            '(' | '[' | '{' => {
                nesting += 1;
                cur.push(ch);
            }
            ')' | ']' | '}' => {
                nesting = nesting.saturating_sub(1);
                cur.push(ch);
            }
            ',' if nesting == 0 => {
                let raw = cur.trim();
                let name = raw
                    .split('=')
                    .next()
                    .unwrap_or(raw)
                    .split(':')
                    .next()
                    .unwrap_or(raw)
                    .trim();
                if !name.is_empty()
                    && !matches!(name, "self" | "cls" | "*" | "/")
                    && !name.starts_with('*')
                {
                    out.push(name.to_owned());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let raw = cur.trim();
    let name = raw
        .split('=')
        .next()
        .unwrap_or(raw)
        .split(':')
        .next()
        .unwrap_or(raw)
        .trim();
    if !name.is_empty()
        && !matches!(name, "self" | "cls" | "*" | "/")
        && !name.starts_with('*')
    {
        out.push(name.to_owned());
    }
    out
}

/// Synthesize `Calls` edges from Python `test_*` functions/methods and `@pytest.fixture`
/// functions to visible `@pytest.fixture` providers matching their parameter names,
/// `@pytest.mark.usefixtures(...)` markers (function, class, or module `pytestmark`), or
/// `autouse=True` fixture scope.
fn synthesize_pytest_fixture_edges(
    files: &[ResolvedFileInput],
    import_table: &HashMap<FileId, FileImportBindings>,
    target_files: Option<&HashSet<FileId>>,
    insert_edge: &mut impl FnMut(ResolvedEdge) -> bool,
) {
    struct FixtureInfo<'a> {
        file_id: FileId,
        rel_path: &'a str,
        dir: &'a str,
        is_conftest: bool,
        autouse: bool,
        class_parent_key: Option<&'a str>,
        nid: NodeId,
    }

    fn parse_usefixtures_from_decorator(dec: &str) -> Vec<String> {
        let clean = dec.trim().trim_start_matches('@');
        let Some((head, rest)) = clean.split_once('(') else {
            return Vec::new();
        };
        if head.trim().rsplit('.').next() != Some("usefixtures") {
            return Vec::new();
        }
        let inner = rest.trim().trim_end_matches(')');
        inner
            .split(',')
            .map(|p| p.trim().trim_matches(['"', '\'']).to_owned())
            .filter(|s| !s.is_empty())
            .collect()
    }

    fn parse_fixture_name_from_decorator(dec: &str) -> Option<String> {
        let clean = dec.trim().trim_start_matches('@');
        let (head, rest) = clean.split_once('(')?;
        if head.trim().rsplit('.').next() != Some("fixture") {
            return None;
        }
        let inner = rest.trim().trim_end_matches(')');
        for part in inner.split(',') {
            if let Some((k, v)) = part.split_once('=')
                && k.trim() == "name"
            {
                let name = v.trim().trim_matches(['"', '\'']).trim();
                if !name.is_empty() {
                    return Some(name.to_owned());
                }
            }
        }
        None
    }

    let mut fixtures_by_name: HashMap<String, Vec<FixtureInfo<'_>>> = HashMap::new();
    let mut fixture_nids: HashSet<NodeId> = HashSet::new();

    for file in files {
        if file.language != "python" {
            continue;
        }
        let is_conftest = file.rel_path == "conftest.py" || file.rel_path.ends_with("/conftest.py");
        let dir = file.rel_path.rsplit_once('/').map_or("", |(d, _)| d);

        for sym in &file.nodes {
            if !matches!(sym.kind, NodeKind::Function | NodeKind::Method) {
                continue;
            }
            let attr_match = file
                .file_facts
                .attrs
                .iter()
                .filter(|a| a.name.rsplit('.').next().unwrap_or(&a.name) == "fixture")
                .find(|a| a.target_symbol.as_deref() == Some(sym.name.as_str()))
                .or_else(|| {
                    file.file_facts
                        .attrs
                        .iter()
                        .filter(|a| {
                            a.name.rsplit('.').next().unwrap_or(&a.name) == "fixture"
                                && a.target_symbol.is_none()
                                && a.line <= sym.start_line
                                && sym.start_line.saturating_sub(a.line) <= 4
                        })
                        .max_by_key(|a| a.line)
                });
            let dec_match = sym.decorators.iter().any(|d| {
                let clean = d.trim().trim_start_matches('@');
                let head = clean.split('(').next().unwrap_or(clean).trim();
                head.rsplit('.').next() == Some("fixture")
            });
            if attr_match.is_none() && !dec_match {
                continue;
            }
            let autouse = attr_match.is_some_and(|a| {
                a.named_args
                    .iter()
                    .any(|(k, v)| k == "autouse" && v.trim() == "True")
            }) || sym.decorators.iter().any(|d| {
                let clean = d.trim().trim_start_matches('@');
                let head = clean.split('(').next().unwrap_or(clean).trim();
                head.rsplit('.').next() == Some("fixture")
                    && clean.contains("autouse")
                    && clean.contains("True")
            });
            let exposed_name = attr_match
                .and_then(|a| {
                    a.named_args
                        .iter()
                        .find(|(k, _)| k == "name")
                        .map(|(_, v)| v.trim_matches(['"', '\'']).to_owned())
                })
                .filter(|n| !n.is_empty())
                .or_else(|| {
                    sym.decorators
                        .iter()
                        .find_map(|d| parse_fixture_name_from_decorator(d))
                })
                .unwrap_or_else(|| sym.name.clone());
            fixture_nids.insert(sym.nid);
            fixtures_by_name
                .entry(exposed_name)
                .or_default()
                .push(FixtureInfo {
                    file_id: file.file_id,
                    rel_path: &file.rel_path,
                    dir,
                    is_conftest,
                    autouse,
                    class_parent_key: (sym.kind == NodeKind::Method)
                        .then_some(sym.parent_key.as_deref())
                        .flatten(),
                    nid: sym.nid,
                });
        }
    }

    if fixtures_by_name.is_empty() {
        return;
    }

    for file in files {
        if file.language != "python" || !should_resolve_file(file.file_id, target_files) {
            continue;
        }
        let bindings = import_table.get(&file.file_id);

        let mut module_usefixtures: Vec<String> = Vec::new();
        for a in &file.file_facts.attrs {
            let leaf = a.name.rsplit('.').next().unwrap_or(&a.name);
            if leaf == "usefixtures" && a.target_symbol.as_deref() == Some("__module__") {
                for arg in &a.args {
                    let clean = arg.trim().trim_matches(['"', '\'']);
                    if !clean.is_empty() {
                        module_usefixtures.push(clean.to_owned());
                    }
                }
            }
        }

        let mut class_usefixtures: HashMap<&str, Vec<String>> = HashMap::new();
        let mut class_usefixtures_by_name: HashMap<&str, Vec<String>> = HashMap::new();
        for cls in &file.nodes {
            if cls.kind != NodeKind::Class {
                continue;
            }
            let mut names = Vec::new();
            for d in &cls.decorators {
                names.extend(parse_usefixtures_from_decorator(d));
            }
            for a in &file.file_facts.attrs {
                let leaf = a.name.rsplit('.').next().unwrap_or(&a.name);
                if leaf == "usefixtures"
                    && (a.target_symbol.as_deref() == Some(cls.name.as_str())
                        || (a.target_symbol.is_none()
                            && a.line <= cls.start_line
                            && cls.start_line.saturating_sub(a.line) <= 12))
                {
                    for arg in &a.args {
                        let clean = arg.trim().trim_matches(['"', '\'']);
                        if !clean.is_empty() {
                            names.push(clean.to_owned());
                        }
                    }
                }
            }
            if !names.is_empty() {
                class_usefixtures_by_name.insert(cls.name.as_str(), names.clone());
                class_usefixtures.insert(cls.local_key.as_str(), names);
            }
        }

        let visible_autouse: Vec<&FixtureInfo<'_>> = fixtures_by_name
            .values()
            .flatten()
            .filter(|f| {
                f.autouse
                    && (f.file_id == file.file_id
                        || (f.is_conftest
                            && (f.dir.is_empty()
                                || file.rel_path.starts_with(&format!("{}/", f.dir)))))
            })
            .collect();

        for sym in &file.nodes {
            if !matches!(sym.kind, NodeKind::Function | NodeKind::Method) {
                continue;
            }
            let is_test_fn = sym.name.starts_with("test_") || sym.name.ends_with("_test");
            let is_fixture_fn = fixture_nids.contains(&sym.nid);
            if !is_test_fn && !is_fixture_fn {
                continue;
            }

            let mut requested_names: Vec<String> = sym
                .signature
                .as_deref()
                .map(extract_py_param_names)
                .unwrap_or_default();

            for d in &sym.decorators {
                requested_names.extend(parse_usefixtures_from_decorator(d));
            }
            for a in &file.file_facts.attrs {
                let leaf = a.name.rsplit('.').next().unwrap_or(&a.name);
                if leaf == "usefixtures"
                    && a.target_symbol.as_deref() != Some("__module__")
                    && (a.target_symbol.as_deref() == Some(sym.name.as_str())
                        || (a.target_symbol.is_none()
                            && a.line <= sym.start_line
                            && sym.start_line.saturating_sub(a.line) <= 12))
                {
                    for arg in &a.args {
                        let clean = arg.trim().trim_matches(['"', '\'']);
                        if !clean.is_empty() {
                            requested_names.push(clean.to_owned());
                        }
                    }
                }
            }
            if let Some(cf) = sym
                .parent_key
                .as_deref()
                .and_then(|pk| class_usefixtures.get(pk))
                .or_else(|| {
                    owner_name_from_qname(&sym.qualified_name, &sym.name)
                        .and_then(|owner| class_usefixtures_by_name.get(owner))
                })
            {
                requested_names.extend(cf.iter().cloned());
            }
            if is_test_fn {
                requested_names.extend(module_usefixtures.iter().cloned());
            }

            let mut emitted_targets: HashSet<NodeId> = HashSet::new();
            for pname in requested_names {
                let Some(cands) = fixtures_by_name.get(&pname) else {
                    continue;
                };
                // Precedence: same file > deepest ancestor `conftest.py` > explicitly imported fixture.
                let same_file = cands
                    .iter()
                    .find(|f| f.file_id == file.file_id && f.nid != sym.nid)
                    .map(|f| f.nid);
                let chosen = same_file
                    .or_else(|| {
                        cands
                            .iter()
                            .filter(|f| {
                                f.is_conftest
                                    && f.nid != sym.nid
                                    && (f.dir.is_empty()
                                        || file.rel_path.starts_with(&format!("{}/", f.dir)))
                            })
                            .max_by_key(|f| (f.dir.len(), f.rel_path))
                            .map(|f| f.nid)
                    })
                    .or_else(|| {
                        bindings
                            .and_then(|fb| fb.lookup_named_at(&pname, sym.start_line))
                            .and_then(|nids| {
                                nids.iter()
                                    .copied()
                                    .find(|&n| n != sym.nid && fixture_nids.contains(&n))
                            })
                    });
                if let Some(target_nid) = chosen
                    && emitted_targets.insert(target_nid)
                {
                    insert_edge(ResolvedEdge {
                        src: sym.nid,
                        dst: target_nid,
                        kind: EdgeKind::Calls,
                        callsite_line: sym.start_line,
                        col: 0,
                        flags: EdgeFlags::SYNTHESIZED
                            .with_provenance(ProvenanceTier::Inferred)
                            .with_call_kind(CallKind::Callback),
                        confidence: 80,
                        pass: 3,
                        meta: None,
                    });
                }
            }

            if is_test_fn {
                for f in &visible_autouse {
                    if f.nid == sym.nid {
                        continue;
                    }
                    if f.class_parent_key.is_some()
                        && f.class_parent_key != sym.parent_key.as_deref()
                    {
                        continue;
                    }
                    if emitted_targets.insert(f.nid) {
                        insert_edge(ResolvedEdge {
                            src: sym.nid,
                            dst: f.nid,
                            kind: EdgeKind::Calls,
                            callsite_line: sym.start_line,
                            col: 0,
                            flags: EdgeFlags::SYNTHESIZED
                                .with_provenance(ProvenanceTier::Inferred)
                                .with_call_kind(CallKind::Callback),
                            confidence: 80,
                            pass: 3,
                            meta: None,
                        });
                    }
                }
            }
        }
    }
}

/// Stamp `(ProvenanceTier, CallKind, confidence)` onto a resolved Pass 1–3 edge.
///
/// Preserves C/C++ preprocessor-guarded edges (`EdgeFlags::GUARDED`) at `ProvenanceTier::Inferred`
/// (`confidence = 70`) even when resolved via Pass 1 or Pass 3a, and keeps `EdgeFlags::OBSERVED`
/// orthogonal.
fn stamp_resolved_edge_flags(
    raw_flags: EdgeFlags,
    edge_kind: EdgeKind,
    receiver: Option<&str>,
    dst_sym: Option<&AllocatedSymbol>,
    base_provenance: ProvenanceTier,
    base_confidence: u8,
) -> (EdgeFlags, u8) {
    let (provenance, confidence) = if raw_flags.contains(EdgeFlags::GUARDED)
        && base_provenance != ProvenanceTier::Ambiguous
    {
        (ProvenanceTier::Inferred, 70)
    } else {
        (base_provenance, base_confidence)
    };
    let call_kind = infer_call_kind(edge_kind, receiver, raw_flags, dst_sym);
    let stamped = raw_flags
        .with_provenance(provenance)
        .with_call_kind(call_kind);
    (stamped, confidence)
}

fn infer_call_kind(
    kind: EdgeKind,
    receiver: Option<&str>,
    flags: EdgeFlags,
    dst_sym: Option<&AllocatedSymbol>,
) -> CallKind {
    if flags.contains(EdgeFlags::CROSS_TIER) {
        return CallKind::CrossTier;
    }
    if flags.contains(EdgeFlags::DYNAMIC) {
        return CallKind::DynamicDispatch;
    }
    match kind {
        EdgeKind::Imports
        | EdgeKind::Exports
        | EdgeKind::Extends
        | EdgeKind::Implements
        | EdgeKind::TypeOf
        | EdgeKind::Returns => CallKind::ImportOrReexport,
        EdgeKind::Instantiates => CallKind::Constructor,
        EdgeKind::Decorates => CallKind::MacroOrDecorator,
        EdgeKind::Overrides => CallKind::Method,
        EdgeKind::Calls => {
            if receiver.is_some() {
                CallKind::Method
            } else if dst_sym.is_some_and(|s| {
                matches!(s.kind, NodeKind::Class | NodeKind::Struct)
                    || matches!(s.name.as_str(), "__init__" | "constructor")
            }) {
                CallKind::Constructor
            } else if flags.contains(EdgeFlags::SYNTHESIZED) {
                CallKind::Callback
            } else {
                CallKind::Direct
            }
        }
        EdgeKind::References => {
            if flags.contains(EdgeFlags::SYNTHESIZED) {
                CallKind::Callback
            } else {
                CallKind::Direct
            }
        }
        EdgeKind::Contains => CallKind::Direct,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_ref(target: &str, receiver: Option<&str>, kind: EdgeKind) -> ExtractedRef {
        ExtractedRef {
            from_key: "f1".to_owned(),
            target_name: target.to_owned(),
            receiver: receiver.map(str::to_owned),
            edge_kind: kind,
            line: 1,
            col: 0,
            flags: EdgeFlags::NONE,
        }
    }

    #[test]
    fn pass0_filters_keywords_primitives_empty_and_stdlib_receivers() {
        assert!(is_hard_negative_ref(&mk_ref("", None, EdgeKind::Calls), "typescript"));
        assert!(is_hard_negative_ref(&mk_ref("return", None, EdgeKind::Calls), "typescript"));
        assert!(is_hard_negative_ref(&mk_ref("i32", None, EdgeKind::TypeOf), "typescript"));
        assert!(is_hard_negative_ref(&mk_ref("string", None, EdgeKind::TypeOf), "typescript"));
        assert!(is_hard_negative_ref(&mk_ref(
            "log",
            Some("console"),
            EdgeKind::Calls
        ), "typescript"));
        assert!(is_hard_negative_ref(&mk_ref(
            "parse",
            Some("JSON"),
            EdgeKind::Calls
        ), "typescript"));
        assert!(!is_hard_negative_ref(&mk_ref(
            "verifyToken",
            Some("authService"),
            EdgeKind::Calls
        ), "typescript"));
        assert!(!is_hard_negative_ref(&mk_ref(
            "./routes/users",
            None,
            EdgeKind::Imports
        ), "typescript"));
    }

    #[test]
    fn param_type_parser_extracts_ts_rust_go_and_java_hints() {
        assert_eq!(
            parse_param_types_from_signature("function handle(svc: UserService, n: number)"),
            vec![("svc".to_owned(), "UserService".to_owned())]
        );
        assert_eq!(
            parse_param_types_from_signature("pub fn run(&self, repo: &mut OrderRepo)"),
            vec![("repo".to_owned(), "OrderRepo".to_owned())]
        );
        assert_eq!(
            parse_param_types_from_signature("func Process(store *BillingStore, id int)"),
            vec![("store".to_owned(), "BillingStore".to_owned())]
        );
        assert_eq!(
            parse_param_types_from_signature("void execute(PaymentClient client, int retries)"),
            vec![("client".to_owned(), "PaymentClient".to_owned())]
        );
    }

    #[test]
    fn posix_join_normalizes_relative_imports() {
        assert_eq!(
            normalize_posix_join("packages/api/src/routes", "../services/user"),
            Some("packages/api/src/services/user".to_owned())
        );
        assert_eq!(
            normalize_posix_join("src", "./utils"),
            Some("src/utils".to_owned())
        );
        assert_eq!(normalize_posix_join("", "../escape"), None);
    }
}
