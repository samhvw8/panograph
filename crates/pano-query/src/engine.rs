//! Unified synchronous retrieval engine (`pano-query::engine`).
//!
//! Opens either a D1 `.panograph/` index (`StackedGraph` mmap + `delta.cg` +
//! worktree `overlay.cg` + strictly read-only `panograph.db` FTS5) **or**
//! seamlessly falls back to a strictly read-only legacy `.codegraph/codegraph.db`
//! (`v18`, zero bytes written!).

use std::borrow::Cow;
use std::cell::{OnceCell, RefCell};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use pano_contracts::ContractRole;
use pano_contracts::escape::UNRESOLVED_PREFIX;
use pano_core::{
    ContractKind, EdgeFlags, EdgeKind, FileId, Freshness, FreshnessMode, NodeId, NodeKind,
    PackageId, ProvenanceTier,
};
use pano_resolve::{DEFAULT_SLICE_BUDGET, SliceCandidate, SymbolTexts, demand_slice, symbol_texts};
use pano_storage::cg_format::{
    NODE_FLAG_ABSTRACT, NODE_FLAG_ENTRYPOINT, NODE_FLAG_EXPORTED, NODE_FLAG_GENERATED,
    NODE_FLAG_TEST,
};
use pano_storage::manifest::{CURRENT_MANIFEST_FILE, OVERLAY_META_FILE, WORKTREE_MANIFEST_FILE};
use pano_storage::{
    AdjacentEdge, BitmapTag, CgSnapshot, CurrentManifest, DbOpenMode, DeltaGraph, DualRootMapper,
    LegacyNodeRecord, LegacyV18Store, NodeRecord, OverlayMeta, PanoDb, RoOpenOptions,
    StackedGraph, WorktreeManifest, open_db_ro,
};
use pano_workspace::NestedRepoEntry;
use roaring::RoaringBitmap;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};

use crate::hygiene::{DeadCodeReport, UnreachableFilesReport, analyze_dead_code, find_unreachable_files};
use crate::observed::{AffectedTest, TestEvidence, tia_for_symbols};
use crate::parallel;
use crate::rank_signals::{
    NL_FRAMING_WORDS, PathMatch, PathTerms, compound_name_match, fts_or_query,
    is_identifier_shaped_token, is_module_head, light_stem,
    split_identifier_words_ordered,
};
use crate::selector::{
    ContractFilterToken, ContractStatusFilter, MAX_TRAVERSAL_DEPTH, ObservedSourceFilter,
    Predicate, SelectorExpr, TraversalDir, levenshtein, parse_selector, parse_selector_lenient,
};
use crate::{QueryError, Result};

/// Evidence summary collected during bare-bag ranking for the minimum-evidence abstention gate (`K3`).
#[derive(Debug, Default, Clone)]
struct BagEvidence {
    has_compound_code_match: bool,
    total_words: usize,
    matched_words: usize,
}

/// Apply caller-count truncation (`limit > 0`) to a [`BlastResult`] and populate
/// `returned`, `total`, `truncated` metadata (`W1.2`).
fn apply_blast_truncation(blast: &mut BlastResult, limit: usize) {
    let total_callers = blast
        .direct_callers
        .len()
        .saturating_add(blast.transitive_callers.len());
    blast.total = total_callers;
    if limit > 0 && total_callers > limit {
        let keep_direct = blast.direct_callers.len().min(limit);
        blast.direct_callers.truncate(keep_direct);
        let rem = limit.saturating_sub(keep_direct);
        blast.transitive_callers.truncate(rem);
        blast.returned = blast
            .direct_callers
            .len()
            .saturating_add(blast.transitive_callers.len());
        blast.truncated = blast.returned < blast.total;
        if blast.truncated {
            blast.warnings.push(format!(
                "callers capped at {} [truncated: {}/{}]; pass --limit 0 for all callers",
                limit, blast.returned, blast.total
            ));
        }
    } else {
        blast.returned = total_callers;
        blast.truncated = false;
    }
}

/// Start of the [`FindResult::warnings`] entry for selector-looking input that did not parse.
pub const SYNTAX_WARNING_PREFIX: &str = "WARNING: selector syntax error";

/// Start of the [`FindResult::warnings`] entry for a flow query that found no path.
pub const NO_PATH_PREFIX: &str = "no path found";

const EMPTY_FLOW_SET: &str = "flow: empty source or target set";

/// Options controlling how [`QueryEngine::open_with_options`] opens an index.
#[derive(Debug, Clone, Default)]
pub struct EngineOpenOptions {
    pub ro_options: RoOpenOptions,
    /// Optional working directory inside `repo_root` used to resolve bare `pkg:`.
    pub cwd: Option<PathBuf>,
}

/// Indexed file metadata cached in memory for `O(1)` path/package lookups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub file_id: FileId,
    pub path: String,
    pub pkg_id: PackageId,
    pub language: u8,
    pub language_name: String,
    pub size: i64,
    pub node_count: u32,
    pub flags: u32,
    pub is_test: bool,
    pub is_generated: bool,
}

/// Indexed workspace package metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageEntry {
    pub pkg_id: PackageId,
    pub name: String,
    pub root_path: String,
    pub ecosystem: String,
    pub manifest_rel: String,
    pub flags: u32,
}

/// Rich symbol detail combining CSR [`NodeRecord`] with SQLite metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeDetail {
    pub nid: NodeId,
    pub file_id: FileId,
    pub file_path: String,
    pub pkg_id: PackageId,
    pub pkg_name: String,
    pub kind: NodeKind,
    pub lang: u8,
    pub flags: u32,
    pub arity: u8,
    pub start_line: u32,
    pub end_line: u32,
    pub name: String,
    pub qualified_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docstring: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decorators: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_type: Option<String>,
    pub is_exported: bool,
    pub is_test: bool,
    pub is_generated: bool,
    pub is_entrypoint: bool,
}

/// Guard / synthesis metadata attached to a directed edge.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeAnnotation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synth_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_json: Option<String>,
}

/// Persisted cross-boundary contract row loaded from `panograph.db` (zero disk scans).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedContract {
    pub contract_pk: i64,
    pub file_id: FileId,
    pub file_path: String,
    pub contract_type: ContractKind,
    pub key: String,
    pub role: ContractRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq_order: Option<i64>,
    pub line: u32,
    pub pkg_id: PackageId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nid: Option<NodeId>,
    pub confidence: u8,
    pub flags: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta_json: Option<String>,
}

/// Observed runtime/test edge loaded from `observed_edges`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedEdgeInfo {
    pub src_nid: NodeId,
    pub dst_nid: NodeId,
    pub source_kind: u8,
    pub test_nid: u32,
    pub hit_count: u32,
    pub confidence: u8,
    pub observed_at: i64,
}

/// Unresolved reference row (used to surface dynamic boundaries).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnresolvedRefInfo {
    pub from_nid: NodeId,
    pub file_id: FileId,
    pub reference_kind: u8,
    pub line: u32,
    pub reference_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidates: Option<String>,
}

/// Literal / config / error string hit returned by `lit:` or FTS search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiteralHit {
    pub file_id: FileId,
    pub file_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nid: Option<NodeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_name: Option<String>,
    pub line: u32,
    pub snippet: String,
}

/// Dynamic boundary end-cap ("Where the graph stops") populated by `demand_slice`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicBoundary {
    pub at_nid: NodeId,
    pub at_symbol: String,
    pub file_path: String,
    pub line: u32,
    pub reason: String,
    pub candidates: Vec<SliceCandidate>,
    pub elapsed_us: u64,
    pub budget_exhausted: bool,
}

const fn default_confidence_u8() -> u8 {
    100
}

/// Default caller cap for [`QueryEngine::blast`] (`0` = unlimited via [`QueryEngine::blast_with_limit`]).
pub const DEFAULT_BLAST_CALLER_LIMIT: usize = 50;

/// Compute `(weakest_confidence, weakest_provenance)` across all hops of a [`FlowPath`].
#[must_use]
pub fn compute_weakest_hop(hops: &[FlowHop]) -> (u8, ProvenanceTier) {
    if hops.is_empty() {
        return (100, ProvenanceTier::Extracted);
    }
    let min_conf = hops.iter().map(|h| h.confidence).min().unwrap_or(100);
    let max_tier = hops
        .iter()
        .map(|h| h.provenance)
        .max()
        .unwrap_or(ProvenanceTier::Extracted);
    (min_conf, max_tier)
}

/// Single hop along a guarded execution flow path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowHop {
    pub from_nid: NodeId,
    pub from_name: String,
    pub from_file: String,
    pub from_line: u32,
    pub to_nid: NodeId,
    pub to_name: String,
    pub to_file: String,
    pub to_line: u32,
    pub edge_kind: EdgeKind,
    pub callsite_line: u32,
    pub via: Option<String>,
    pub when_guard: Option<String>,
    pub observed: bool,
    pub cross_tier: bool,
    pub dynamic: bool,
    pub synthesized: bool,
    #[serde(default = "default_confidence_u8")]
    pub confidence: u8,
    #[serde(default)]
    pub provenance: ProvenanceTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered_at: Option<String>,
}

/// Complete guarded flow path from a source symbol to a target symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowPath {
    pub nodes: Vec<NodeId>,
    pub hops: Vec<FlowHop>,
    pub unnamed_bridge_count: usize,
    pub has_observed: bool,
    pub has_cross_tier: bool,
    #[serde(default = "default_confidence_u8")]
    pub weakest_confidence: u8,
    #[serde(default)]
    pub weakest_provenance: ProvenanceTier,
}

/// Options controlling [`QueryEngine::flow`] and [`QueryEngine::flow_between_nodes`].
#[derive(Debug, Clone)]
pub struct FlowOptions {
    pub max_hops: u8,
    pub max_paths: usize,
    /// Maximum unnamed intermediate bridge hops allowed when connecting named symbols.
    /// `None` allows any intermediate hop up to `max_hops`.
    pub max_unnamed_bridges: Option<usize>,
    pub include_observed: bool,
    pub include_cross_tier: bool,
    pub slice_budget: Duration,
}

impl Default for FlowOptions {
    fn default() -> Self {
        Self {
            max_hops: 8,
            max_paths: 4,
            max_unnamed_bridges: None,
            include_observed: true,
            include_cross_tier: true,
            slice_budget: DEFAULT_SLICE_BUDGET,
        }
    }
}

/// Output of [`QueryEngine::flow`] / [`QueryEngine::flow_between_nodes`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowResult {
    pub paths: Vec<FlowPath>,
    pub dynamic_boundaries: Vec<DynamicBoundary>,
    pub warnings: Vec<String>,
}

/// Impacted symbol entry in [`BlastResult`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactedSymbol {
    pub nid: NodeId,
    pub name: String,
    pub qualified_name: String,
    pub kind: NodeKind,
    pub file_path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub distance: u8,
    pub via_edge_kind: EdgeKind,
    pub observed: bool,
    pub cross_tier: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// Cross-tier contract consumer impacted by a target symbol or file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactedContractConsumer {
    pub contract_type: ContractKind,
    pub key: String,
    pub consumer_file: String,
    pub consumer_line: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer_nid: Option<NodeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer_name: Option<String>,
    pub producer_file: String,
    pub producer_line: u32,
}

/// Transitive impact radius returned by [`QueryEngine::blast`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlastResult {
    pub seeds: Vec<NodeDetail>,
    pub depth: u8,
    pub direct_callers: Vec<ImpactedSymbol>,
    pub transitive_callers: Vec<ImpactedSymbol>,
    pub callees: Vec<ImpactedSymbol>,
    pub contract_consumers: Vec<ImpactedContractConsumer>,
    pub affected_tests: Vec<AffectedTest>,
    #[serde(default)]
    pub returned: usize,
    #[serde(default)]
    pub total: usize,
    #[serde(default)]
    pub truncated: bool,
    pub warnings: Vec<String>,
}

impl BlastResult {
    /// Formatted `[truncated: R/T]` badge when caller lists were bounded (`W1.2`).
    #[must_use]
    pub fn truncation_badge(&self) -> Option<String> {
        if self.truncated {
            Some(format!("[truncated: {}/{}]", self.returned, self.total))
        } else {
            None
        }
    }
}

/// Single file entry inside [`MapResult`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapFileNode {
    pub file_id: FileId,
    pub path: String,
    pub pkg_id: PackageId,
    pub pkg_name: String,
    pub language: String,
    pub node_count: u32,
    pub is_test: bool,
    pub is_generated: bool,
    pub is_entrypoint: bool,
    /// `R` — count of distinct other files directly depending on this file.
    pub direct_dependents: usize,
    pub direct_dependencies: usize,
}

/// Single package summary inside [`MapResult`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapPackageNode {
    pub pkg_id: PackageId,
    pub name: String,
    pub root_path: String,
    pub ecosystem: String,
    pub file_count: usize,
    pub node_count: usize,
    pub direct_dependents: usize,
    pub languages: BTreeMap<String, usize>,
}

/// File-level strongly connected component (`len >= 2` or self-loop) detected by Tarjan SCC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportCycle {
    pub file_ids: Vec<FileId>,
    pub files: Vec<String>,
    pub packages: Vec<String>,
}

/// Repository topology and Tarjan SCC cycle report returned by [`QueryEngine::map`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MapResult {
    pub packages: Vec<MapPackageNode>,
    pub files: Vec<MapFileNode>,
    pub file_edges: Vec<(FileId, FileId)>,
    pub package_edges: Vec<(PackageId, PackageId)>,
    pub cycles: Vec<ImportCycle>,
    pub entrypoints: Vec<String>,
}

/// Health classification for a grouped cross-boundary contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContractStatus {
    Matched,
    Orphan,
    Drift,
    Undef,
}

/// Single producer, consumer, schema, or migration endpoint for a contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractEndpoint {
    pub file_id: FileId,
    pub file_path: String,
    pub line: u32,
    pub role: ContractRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq_order: Option<i64>,
    pub pkg_id: PackageId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nid: Option<NodeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_name: Option<String>,
    pub confidence: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta_json: Option<String>,
    /// The code does not say which HTTP method this side uses (`fetch(url, init)`), or it serves
    /// every method.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub any_method: bool,
}

/// Grouped contract across all producers, consumers, schemas, and ordered migrations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractGroup {
    pub contract_type: ContractKind,
    pub key: String,
    pub status: ContractStatus,
    pub producers: Vec<ContractEndpoint>,
    pub consumers: Vec<ContractEndpoint>,
    pub schemas: Vec<ContractEndpoint>,
    pub migrations: Vec<ContractEndpoint>,
    pub drift_reason: Option<String>,
}

/// One source file in memory.
struct SourceFile {
    /// Size and modification time when the text was read.
    stamp: (u64, SystemTime),
    text: String,
    /// Byte offset of each line.
    line_starts: Vec<usize>,
}

/// Source files kept in memory at the same time. One answer reads about 30.
const MAX_CACHED_SOURCES: usize = 64;

/// Filter specification for [`QueryEngine::contracts`].
#[derive(Debug, Clone, Default)]
pub struct ContractQuery {
    pub types: Vec<ContractKind>,
    pub statuses: Vec<ContractStatus>,
    pub pkg_ids: Option<HashSet<PackageId>>,
    pub file_ids: Option<HashSet<FileId>>,
    pub key_contains: Option<String>,
}

/// Persisted contracts report returned by [`QueryEngine::contracts`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractsReport {
    pub groups: Vec<ContractGroup>,
    pub total_records: usize,
    pub matched_count: usize,
    pub orphan_count: usize,
    pub drift_count: usize,
    pub undef_count: usize,
}

/// Single ancestor or subtype entry in [`TypeHierarchyResult`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeRelation {
    pub nid: NodeId,
    pub name: String,
    pub qualified_name: String,
    pub kind: NodeKind,
    pub file_path: String,
    pub start_line: u32,
    pub edge_kind: EdgeKind,
    pub depth: u8,
}

/// Type hierarchy report returned by [`QueryEngine::implementations`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypeHierarchyResult {
    pub targets: Vec<NodeDetail>,
    pub ancestors: Vec<TypeRelation>,
    pub subtypes: Vec<TypeRelation>,
    pub implementation_count: usize,
}

/// Ranked candidate returned by [`QueryEngine::find`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RankedMatch {
    pub detail: NodeDetail,
    pub score: i32,
    pub match_reasons: Vec<String>,
    pub matched_lines: Vec<u32>,
}

/// Options controlling [`QueryEngine::find`].
#[derive(Debug, Clone)]
pub struct FindOptions {
    pub limit: usize,
    pub max_chars: usize,
    pub include_tests: bool,
    pub include_generated: bool,
    pub include_flows: bool,
    pub include_blast: bool,
    pub strict_selector: bool,
    pub slice_budget: Duration,
    /// Optional per-call working directory for resolving bare `pkg:` (avoids sticky `self.cwd`).
    pub cwd: Option<PathBuf>,
    /// Auto-detected caller nested repository prefix (for `1.30x` default ranking boost,
    /// `repo:.` resolution, and seed disambiguation without hiding sibling repos).
    pub active_repo_prefix: Option<String>,
    /// Opt-in nested repository filter (`--in-repo` / MCP `scope="repo:..."`). `None` = ALL repos.
    pub repo_filter: Option<String>,
}

impl Default for FindOptions {
    fn default() -> Self {
        Self {
            limit: 25,
            max_chars: crate::knapsack::DEFAULT_MAX_CHARS,
            include_tests: false,
            include_generated: false,
            include_flows: true,
            include_blast: true,
            strict_selector: false,
            slice_budget: DEFAULT_SLICE_BUDGET,
            cwd: None,
            active_repo_prefix: None,
            repo_filter: None,
        }
    }
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// Full hybrid retrieval result returned by [`QueryEngine::find`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindResult {
    pub query: String,
    pub matches: Vec<RankedMatch>,
    pub literal_hits: Vec<LiteralHit>,
    pub flows: Vec<FlowPath>,
    pub neighbors: Vec<ImpactedSymbol>,
    pub contracts: Vec<ContractGroup>,
    pub affected_tests: Vec<AffectedTest>,
    pub dynamic_boundaries: Vec<DynamicBoundary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_symbols: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub omitted_flows: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub omitted_matches: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub omitted_neighbors: usize,
    pub warnings: Vec<String>,
    pub elapsed_us: u64,
}

impl FindResult {
    /// Number of returned ranked matches (`W1.2`).
    #[must_use]
    pub fn returned(&self) -> usize {
        self.matches.len()
    }

    /// Total ranked matches before `--limit` truncation (`W1.2`).
    #[must_use]
    pub fn total(&self) -> usize {
        self.matches.len().saturating_add(self.omitted_matches)
    }

    /// True when matches, neighbors, or flows were truncated (`W1.2`).
    #[must_use]
    pub fn truncated(&self) -> bool {
        self.omitted_matches > 0 || self.omitted_neighbors > 0 || self.omitted_flows > 0
    }

    /// Concise `[truncated: R/T]` badge for match truncation when present.
    #[must_use]
    pub fn truncation_badge(&self) -> Option<String> {
        if self.omitted_matches > 0 {
            Some(format!("[truncated: {}/{}]", self.returned(), self.total()))
        } else if self.omitted_neighbors > 0 {
            let ret = self.neighbors.len();
            let tot = ret.saturating_add(self.omitted_neighbors);
            Some(format!("[truncated: {ret}/{tot}]"))
        } else if self.omitted_flows > 0 {
            let ret = self.flows.len();
            let tot = ret.saturating_add(self.omitted_flows);
            Some(format!("[truncated: {ret}/{tot}]"))
        } else {
            None
        }
    }
}

/// Best matches whose contracts a `find` answer follows.
const FLOW_ANCHOR_MATCHES: usize = 25;

/// Which contract flows belong to a `find` answer: those of a matched symbol or its direct
/// neighbor, and those of a contract that the query names.
#[derive(Default)]
struct ContractFlowScope<'a> {
    /// Contracts that the query names by route or key.
    groups: Vec<&'a ContractGroup>,
    /// Symbols on either side of `groups`.
    endpoints: HashSet<NodeId>,
    /// The query is nothing but one contract, so its text matches say nothing about others.
    key_only: bool,
}

impl ContractFlowScope<'_> {
    /// True when one named contract connects `src` and `dst`.
    fn names(&self, src: NodeId, dst: NodeId) -> bool {
        self.endpoints.contains(&src) && self.endpoints.contains(&dst)
    }

    fn allows(&self, near: &HashSet<NodeId>, src: NodeId, dst: NodeId) -> bool {
        self.names(src, dst) || (!self.key_only && (near.contains(&src) || near.contains(&dst)))
    }
}

/// Full output of evaluating a [`SelectorExpr`] via [`QueryEngine::eval_selector`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelectorEvalResult {
    pub node_ids: Vec<NodeId>,
    pub file_ids: Vec<FileId>,
    pub flows: Vec<FlowPath>,
    pub contracts: Option<ContractsReport>,
    pub cycles: Option<Vec<ImportCycle>>,
    pub dead_code: Option<DeadCodeReport>,
    pub orphans: Option<UnreachableFilesReport>,
    pub literal_hits: Vec<LiteralHit>,
    pub warnings: Vec<String>,
}

// ============================================================================
// Internal Backend Abstraction (D1 StackedGraph+SQLite vs Legacy v18 RO)
// ============================================================================

struct D1Backend {
    stacked: StackedGraph,
    db: PanoDb,
    db_path: PathBuf,
    is_worktree_overlay: bool,
    has_overlay_db: bool,
    is_read_only: bool,
    epoch: u64,
    /// Extra live node lookup for delta/overlay additions not in base FSTs.
    delta_nodes: Vec<NodeRecord>,
    /// Overlay sidecar metadata (contracts, tombstoned files, added paths) for linked worktrees.
    overlay_meta: Option<OverlayMeta>,
    /// Pre-indexed overlay edge annotations for Bit-31 worktree overlay edges.
    overlay_edge_annotations: HashMap<(NodeId, NodeId, EdgeKind), EdgeAnnotation>,
    /// Files modified or deleted in the worktree (their `main_db` rows are stale).
    overlay_tombstoned_files: HashSet<FileId>,
    /// Files present in the worktree overlay (modified or newly added in the worktree).
    overlay_added_files: HashSet<FileId>,
    /// Distinct `FileId`s present in the pinned `base` snapshot (worktree mode only).
    base_file_ids: Option<HashSet<FileId>>,
}

impl D1Backend {
    /// True if `fid`'s rows in `main_db` (`contracts`, `unresolved_refs`, `edge_meta`) are live.
    fn is_live_main_file(&self, fid: FileId) -> bool {
        if !self.is_worktree_overlay {
            return true;
        }
        !self.overlay_tombstoned_files.contains(&fid)
            && self.base_file_ids.as_ref().is_none_or(|b| b.contains(&fid))
    }

    /// True if `fid`'s FTS5 rows (`file_content_fts`, `nodes_fts`) in `self.db` are live.
    fn is_live_fts_file(&self, fid: FileId) -> bool {
        if self.has_overlay_db {
            true
        } else {
            self.is_live_main_file(fid)
        }
    }
}

/// Read-only legacy `v18` backend. Opening loads only `files` metadata; nodes, edges and
/// name lookups are answered by indexed SQL on demand and memoized in `cache`.
struct LegacyBackend {
    store: LegacyV18Store,
    db_path: PathBuf,
    cache: Mutex<LegacyCache>,
}

struct LegacyMeta {
    signature: Option<String>,
    docstring: Option<String>,
    is_exported: bool,
}

#[derive(Clone)]
struct LegacyNode {
    rec: NodeRecord,
    meta: Arc<LegacyMeta>,
}

/// Memoized legacy lookups (`None` caches a miss).
#[derive(Default)]
struct LegacyCache {
    nodes: HashMap<NodeId, Option<LegacyNode>>,
    /// Set once every node row has been cached (full-scan callers only).
    all_nids: Option<Vec<NodeId>>,
    fwd: HashMap<NodeId, Vec<AdjacentEdge>>,
    rev: HashMap<NodeId, Vec<AdjacentEdge>>,
    edge_meta: HashMap<(NodeId, NodeId, EdgeKind), EdgeAnnotation>,
    exact: HashMap<String, Vec<NodeId>>,
    segment: HashMap<String, Vec<NodeId>>,
}

/// Max nodes kept per segment / substring-fallback lookup on large legacy databases.
const LEGACY_LOOKUP_CAP: usize = 2000;

/// Query phrases (`notification bell` -> `NotificationBell`) whose best definition takes a leading
/// slot ahead of the per-word champions.
const MAX_PHRASE_CHAMPIONS: usize = 3;

enum EngineBackend {
    D1(Box<D1Backend>),
    Legacy(Box<LegacyBackend>),
}

/// Unified synchronous query engine over D1 `.panograph/` or RO legacy `.codegraph/` (`v18`).
pub struct QueryEngine {
    repo_root: PathBuf,
    cwd: Option<PathBuf>,
    mapper: DualRootMapper,
    nested_repos: Vec<NestedRepoEntry>,
    active_call_repo: RefCell<Option<String>>,
    active_call_cwd: RefCell<Option<PathBuf>>,
    backend: EngineBackend,
    files: HashMap<FileId, FileEntry>,
    file_path_to_id: HashMap<String, FileId>,
    packages: HashMap<PackageId, PackageEntry>,
    observed_edges: Vec<ObservedEdgeInfo>,
    observed_by_src: HashMap<NodeId, Vec<ObservedEdgeInfo>>,
    observed_by_dst: HashMap<NodeId, Vec<ObservedEdgeInfo>>,
    /// All contract groups with the number of records, built on first use. One answer needs them
    /// more than once.
    contract_groups: OnceCell<(Vec<ContractGroup>, usize)>,
    /// Source files that answers quote, see [`Self::source_file`].
    sources: RefCell<HashMap<PathBuf, Arc<SourceFile>>>,
    /// Texts of the symbols in the files that a worktree changed, see [`Self::overlay_texts`].
    overlay_texts: RefCell<HashMap<FileId, Arc<Vec<SymbolTexts>>>>,
    /// Cached corpus-frequency Ronin vocabulary for glued lowercase identifier splitting (`W1.1`).
    ronin_vocab: OnceCell<crate::bm25f::RoninVocab>,
}

impl QueryEngine {
    /// Open the index under `repo_root` (prefers D1 `.panograph/`, falls back to RO legacy
    /// `.codegraph/codegraph.db` `v18` with zero bytes written).
    pub fn open(repo_root: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_options(repo_root, EngineOpenOptions::default())
    }

    /// Open the index with custom read-only and working-directory options.
    pub fn open_with_options(
        repo_root: impl AsRef<Path>,
        opts: EngineOpenOptions,
    ) -> Result<Self> {
        let root = repo_root
            .as_ref()
            .canonicalize()
            .unwrap_or_else(|_| repo_root.as_ref().to_path_buf());
        let pano_dir = root.join(".panograph");
        let has_wt = pano_dir.join(WORKTREE_MANIFEST_FILE).exists();
        let has_cur = pano_dir.join(CURRENT_MANIFEST_FILE).exists();

        if has_wt || has_cur {
            return Self::open_d1(root, pano_dir, has_wt, opts);
        }

        // Clean linked worktree that has not written an overlay yet: open main's base snapshot
        // read-only as a zero-overlay worktree view without requiring a prior CLI run.
        if let Ok(disc) = pano_workspace::discover_repo(&root)
            && let pano_workspace::GitCheckout::LinkedWorktree { main_root, .. } = disc.checkout
            && main_root.join(".panograph").join(CURRENT_MANIFEST_FILE).is_file()
        {
            return Self::open_d1(root, pano_dir, true, opts);
        }

        let legacy_db = root.join(".codegraph").join("codegraph.db");
        if let Some(store) = LegacyV18Store::open_if_legacy(&legacy_db, &opts.ro_options)? {
            return Self::open_legacy_v18(root, legacy_db, store, opts);
        }

        Err(QueryError::NotIndexed {
            repo_root: root.display().to_string(),
        })
    }

    fn open_d1(
        root: PathBuf,
        pano_dir: PathBuf,
        is_worktree: bool,
        opts: EngineOpenOptions,
    ) -> Result<Self> {
        let (
            stacked,
            db_path,
            epoch,
            is_worktree_overlay,
            has_overlay_db,
            overlay_meta,
            base_file_ids,
        ) = if is_worktree {
                let wt_manifest_path = pano_dir.join(WORKTREE_MANIFEST_FILE);
                let main_root_opt = pano_workspace::discover_repo(&root)
                    .ok()
                    .and_then(|disc| match disc.checkout {
                        pano_workspace::GitCheckout::LinkedWorktree { main_root, .. } => {
                            Some(main_root)
                        }
                        _ => None,
                    });
                let (base_path, main_delta, overlay, overlay_meta) = if wt_manifest_path.exists() {
                    let wt_manifest = WorktreeManifest::read_from(&wt_manifest_path)?;
                    let base_path = pano_dir.join(&wt_manifest.pinned_base_rel);
                    let main_delta = match &wt_manifest.pinned_delta_rel {
                        Some(rel) => {
                            let p = pano_dir.join(rel);
                            if p.exists() {
                                Some(DeltaGraph::open(&p)?)
                            } else {
                                None
                            }
                        }
                        None => None,
                    };
                    let overlay_path = pano_dir.join("overlay.cg");
                    let overlay = if overlay_path.exists() {
                        Some(DeltaGraph::open(&overlay_path)?)
                    } else {
                        None
                    };
                    let meta = OverlayMeta::read_from(&pano_dir.join(OVERLAY_META_FILE)).ok();
                    (base_path, main_delta, overlay, meta)
                } else {
                    let main_root = main_root_opt.clone().ok_or_else(|| QueryError::NotIndexed {
                        repo_root: root.display().to_string(),
                    })?;
                    let main_pano = main_root.join(".panograph");
                    let main_manifest =
                        CurrentManifest::read_from(&main_pano.join(CURRENT_MANIFEST_FILE))?;
                    let base_path = main_pano
                        .join("snapshots")
                        .join(main_manifest.base_graph_filename());
                    let main_delta = match main_manifest.delta_graph_filename() {
                        Some(name) => {
                            let p = main_pano.join("snapshots").join(name);
                            if p.exists() {
                                Some(DeltaGraph::open(&p)?)
                            } else {
                                None
                            }
                        }
                        None => None,
                    };
                    (base_path, main_delta, None, None)
                };
                let base = CgSnapshot::open_for_queries(&base_path)?;
                let epoch = base.header().snapshot_epoch;
                let mut base_fids = base.all_file_ids();
                if let Some(d) = &main_delta {
                    for rec in d.added_nodes.values() {
                        if !d.tombstone_nids.contains(rec.nid.raw()) {
                            base_fids.insert(rec.file_id);
                        }
                    }
                }
                let stacked = StackedGraph::new(base, main_delta, overlay)?;
                let overlay_db = pano_dir.join("overlay.db");
                let main_worktree_db = main_root_opt.and_then(|main_root| {
                    let candidate = main_root.join(".panograph").join("panograph.db");
                    candidate.exists().then_some(candidate)
                });
                let base_db = base_path
                    .parent()
                    .and_then(Path::parent)
                    .map(|p| p.join("panograph.db"))
                    .unwrap_or_else(|| pano_dir.join("panograph.db"));
                let has_overlay_db = overlay_db.exists();
                let chosen_db = if has_overlay_db {
                    overlay_db
                } else if pano_dir.join("panograph.db").exists() {
                    pano_dir.join("panograph.db")
                } else if let Some(main_db) = main_worktree_db {
                    main_db
                } else {
                    base_db
                };
                (
                    stacked,
                    chosen_db,
                    epoch,
                    true,
                    has_overlay_db,
                    overlay_meta,
                    Some(base_fids),
                )
            } else {
                let manifest = CurrentManifest::read_from(&pano_dir.join(CURRENT_MANIFEST_FILE))?;
                let snapshots_dir = pano_dir.join("snapshots");
                let base = CgSnapshot::open_for_queries(
                    &snapshots_dir.join(manifest.base_graph_filename()),
                )?;
                let epoch = base.header().snapshot_epoch;
                let delta = match manifest.delta_graph_filename() {
                    Some(name) => Some(DeltaGraph::open(&snapshots_dir.join(name))?),
                    None => None,
                };
                let stacked = StackedGraph::new(base, delta, None)?;
                (
                    stacked,
                    pano_dir.join("panograph.db"),
                    epoch,
                    false,
                    false,
                    None,
                    None,
                )
            };

        let db = open_db_ro(&db_path, &opts.ro_options)?;
        let is_read_only = matches!(
            db.open_mode(),
            DbOpenMode::ReadOnlyImmutable | DbOpenMode::ReadOnlyCheckpointedCache { .. }
        );
        let nested_repos: Vec<NestedRepoEntry> = db
            .get_metadata(pano_resolve::META_NESTED_REPOS)
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str::<Vec<NestedRepoEntry>>(&raw).ok())
            .unwrap_or_default();
        let mapper = if is_worktree_overlay {
            let wt_manifest_path = pano_dir.join(WORKTREE_MANIFEST_FILE);
            let from_manifest = WorktreeManifest::read_from(&wt_manifest_path)
                .ok()
                .and_then(|m| match (m.base_root, m.base_prefix) {
                    (Some(br), Some(bp)) if !br.trim().is_empty() && !bp.trim().is_empty() => {
                        Some((PathBuf::from(br), bp))
                    }
                    _ => None,
                });
            let resolved_pair = from_manifest.or_else(|| {
                pano_workspace::resolve_index_root(&root)
                    .ok()
                    .and_then(|r| match r {
                        pano_workspace::ResolvedIndex::WorktreeOverlay {
                            base_root,
                            base_prefix: Some(bp),
                            ..
                        } => Some((base_root, bp)),
                        _ => None,
                    })
            });
            if let Some((base_root, base_prefix)) = resolved_pair {
                DualRootMapper::with_overlay(base_root, Some(base_prefix), root.clone())
            } else {
                DualRootMapper::single(root.clone())
            }
        } else {
            DualRootMapper::single(root.clone())
        };

        let mut delta_by_nid: BTreeMap<NodeId, NodeRecord> = BTreeMap::new();
        if let Some(d) = stacked.delta() {
            for &nid in d.added_nodes.keys() {
                if stacked.contains_node(nid)
                    && let Some(rec) = stacked.get_node(nid)
                {
                    delta_by_nid.insert(nid, rec);
                }
            }
        }
        if let Some(ov) = stacked.overlay() {
            for &nid in ov.added_nodes.keys() {
                if stacked.contains_node(nid)
                    && let Some(rec) = stacked.get_node(nid)
                {
                    delta_by_nid.insert(nid, rec);
                }
            }
        }
        let delta_nodes: Vec<NodeRecord> = delta_by_nid.into_values().collect();

        let packages = if let Some(wt_pkgs) = overlay_meta.as_ref().and_then(|m| m.packages.as_ref())
        {
            wt_pkgs
                .iter()
                .map(|p| {
                    (
                        p.pkg_id,
                        PackageEntry {
                            pkg_id: p.pkg_id,
                            name: p.name.clone(),
                            root_path: p.root_path.clone(),
                            ecosystem: p.ecosystem.clone(),
                            manifest_rel: p.manifest_rel.clone(),
                            flags: p.flags,
                        },
                    )
                })
                .collect()
        } else {
            load_d1_packages(&db)?
        };
        let (mut files, mut file_path_to_id) = load_d1_files(&db)?;

        let mut overlay_tombstoned_files: HashSet<FileId> = HashSet::new();
        let mut overlay_added_files: HashSet<FileId> = HashSet::new();
        if is_worktree_overlay {
            if let Some(meta) = &overlay_meta {
                for &raw in &meta.tombstoned_file_ids {
                    overlay_tombstoned_files.insert(FileId(raw));
                }
                for (raw, rel) in &meta.added_files {
                    let fid = FileId(*raw);
                    overlay_added_files.insert(fid);
                    files.entry(fid).or_insert_with(|| {
                        let rel_path = normalize_rel_path(rel);
                        let is_test = path_looks_like_test(&rel_path);
                        let is_generated = path_looks_like_generated(&rel_path);
                        file_path_to_id.insert(rel_path.clone(), fid);
                        FileEntry {
                            file_id: fid,
                            path: rel_path,
                            pkg_id: PackageId::ROOT,
                            language: 0,
                            language_name: String::new(),
                            size: 0,
                            node_count: 0,
                            flags: 0,
                            is_test,
                            is_generated,
                        }
                    });
                }
            }
            // Hide files deleted in the worktree AND files present only in main's uncommitted
            // delta (absent from the pinned base snapshot and absent from the worktree overlay).
            files.retain(|fid, _| {
                if overlay_added_files.contains(fid) {
                    return true;
                }
                if overlay_tombstoned_files.contains(fid) {
                    return false;
                }
                base_file_ids.as_ref().is_none_or(|b| b.contains(fid))
            });
            file_path_to_id.retain(|_, fid| files.contains_key(fid));
        }

        // Merge newly added worktree/delta files (present in `overlay.cg` / `delta.cg`
        // `NodeKind::File` records, not yet in main's read-only `panograph.db`) and keep
        // `language`/`node_count` accurate for overlay-added/modified files.
        let mut delta_node_counts: HashMap<FileId, u32> = HashMap::new();
        for rec in &delta_nodes {
            *delta_node_counts.entry(rec.file_id).or_insert(0) += 1;
        }
        for rec in &delta_nodes {
            if rec.kind == NodeKind::File {
                let rel_path = normalize_rel_path(if !rec.qualified_name.is_empty() {
                    &rec.qualified_name
                } else {
                    &rec.name
                });
                let lang_name = language_code_to_name(rec.lang).to_string();
                let count = delta_node_counts.get(&rec.file_id).copied().unwrap_or(1);
                if let Some(fe) = files.get_mut(&rec.file_id) {
                    if fe.language_name.is_empty() {
                        fe.pkg_id = rec.pkg_id;
                        fe.language = rec.lang;
                        fe.language_name = lang_name;
                        fe.flags = rec.flags;
                    } else if overlay_added_files.contains(&rec.file_id) {
                        fe.pkg_id = rec.pkg_id;
                    }
                    if fe.node_count == 0 || overlay_added_files.contains(&rec.file_id) {
                        fe.node_count = count;
                    }
                } else if !rel_path.is_empty() {
                    let is_test = (rec.flags & NODE_FLAG_TEST) != 0 || path_looks_like_test(&rel_path);
                    let is_generated =
                        (rec.flags & NODE_FLAG_GENERATED) != 0 || path_looks_like_generated(&rel_path);
                    file_path_to_id.insert(rel_path.clone(), rec.file_id);
                    files.insert(
                        rec.file_id,
                        FileEntry {
                            file_id: rec.file_id,
                            path: rel_path,
                            pkg_id: rec.pkg_id,
                            language: rec.lang,
                            language_name: lang_name,
                            size: 0,
                            node_count: count,
                            flags: rec.flags,
                            is_test,
                            is_generated,
                        },
                    );
                }
            }
        }

        let mut overlay_edge_annotations: HashMap<(NodeId, NodeId, EdgeKind), EdgeAnnotation> =
            HashMap::new();
        if let Some(meta) = &overlay_meta {
            for em in &meta.edge_meta {
                if let Some(kind) = EdgeKind::from_u8(em.kind) {
                    let reg_path = em
                        .registered_at
                        .and_then(|fid| files.get(&fid))
                        .map(|f| f.path.clone());
                    let ann = parse_edge_annotation(
                        em.synth_by.clone(),
                        Some(em.metadata_json.clone()),
                        reg_path,
                    );
                    overlay_edge_annotations
                        .entry((em.src, em.dst, kind))
                        .or_insert(ann);
                }
            }
        }

        let observed_edges = load_d1_observed_edges(&db)?;
        let (observed_by_src, observed_by_dst) = index_observed(&observed_edges);

        Ok(Self {
            repo_root: root,
            cwd: opts.cwd,
            mapper,
            nested_repos,
            active_call_repo: RefCell::new(None),
            active_call_cwd: RefCell::new(None),
            backend: EngineBackend::D1(Box::new(D1Backend {
                stacked,
                db,
                db_path: db_path.to_path_buf(),
                is_worktree_overlay,
                has_overlay_db,
                is_read_only,
                epoch,
                delta_nodes,
                overlay_meta,
                overlay_edge_annotations,
                overlay_tombstoned_files,
                overlay_added_files,
                base_file_ids,
            })),
            files,
            file_path_to_id,
            packages,
            observed_edges,
            observed_by_src,
            observed_by_dst,
            contract_groups: OnceCell::new(),
            sources: RefCell::new(HashMap::new()),
            overlay_texts: RefCell::new(HashMap::new()),
            ronin_vocab: OnceCell::new(),
        })
    }

    fn open_legacy_v18(
        root: PathBuf,
        legacy_db: PathBuf,
        store: LegacyV18Store,
        opts: EngineOpenOptions,
    ) -> Result<Self> {
        // Only `files` metadata + one covering-index `GROUP BY file_path` load on open;
        // nodes and edges stay in SQLite and are fetched lazily by indexed lookups.
        let legacy_files = store.read_files()?;
        let node_counts = store.file_node_counts()?;

        let mut packages = HashMap::new();
        packages.insert(
            PackageId::ROOT,
            PackageEntry {
                pkg_id: PackageId::ROOT,
                name: root
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("root")
                    .to_string(),
                root_path: String::new(),
                ecosystem: "legacy".to_string(),
                manifest_rel: String::new(),
                flags: 0,
            },
        );

        let mut files = HashMap::new();
        let mut file_path_to_id = HashMap::new();
        for (i, lf) in legacy_files.iter().enumerate() {
            let fid = FileId((i as u32) + 1);
            let is_test = path_looks_like_test(&lf.path);
            let is_generated = path_looks_like_generated(&lf.path);
            let lang_code = pano_resolve::language_to_u8(&lf.language);
            let mut flags = 0u32;
            if is_generated {
                flags |= 1;
            }
            if is_test {
                flags |= 2;
            }
            file_path_to_id.insert(lf.path.clone(), fid);
            files.insert(
                fid,
                FileEntry {
                    file_id: fid,
                    path: lf.path.clone(),
                    pkg_id: PackageId::ROOT,
                    language: lang_code,
                    language_name: lf.language.clone(),
                    size: lf.size,
                    node_count: 0,
                    flags,
                    is_test,
                    is_generated,
                },
            );
        }

        // Per-file node counts, plus entries for node `file_path`s missing from `files`.
        for (path, count) in node_counts {
            let fid = match file_path_to_id.get(&path).copied() {
                Some(f) => f,
                None => {
                    let next = FileId((files.len() as u32) + 1);
                    let language = store
                        .first_language_for_path(&path)?
                        .unwrap_or_else(|| "unknown".to_string());
                    let is_test = path_looks_like_test(&path);
                    let is_generated = path_looks_like_generated(&path);
                    file_path_to_id.insert(path.clone(), next);
                    files.insert(
                        next,
                        FileEntry {
                            file_id: next,
                            path: path.clone(),
                            pkg_id: PackageId::ROOT,
                            language: pano_resolve::language_to_u8(&language),
                            language_name: language,
                            size: 0,
                            node_count: 0,
                            flags: 0,
                            is_test,
                            is_generated,
                        },
                    );
                    next
                }
            };
            if let Some(fe) = files.get_mut(&fid) {
                fe.node_count = u32::try_from(count).unwrap_or(u32::MAX);
            }
        }

        Ok(Self {
            repo_root: root.clone(),
            cwd: opts.cwd,
            mapper: DualRootMapper::single(root),
            nested_repos: Vec::new(),
            active_call_repo: RefCell::new(None),
            active_call_cwd: RefCell::new(None),
            backend: EngineBackend::Legacy(Box::new(LegacyBackend {
                store,
                db_path: legacy_db,
                cache: Mutex::new(LegacyCache::default()),
            })),
            files,
            file_path_to_id,
            packages,
            observed_edges: Vec::new(),
            observed_by_src: HashMap::new(),
            observed_by_dst: HashMap::new(),
            contract_groups: OnceCell::new(),
            sources: RefCell::new(HashMap::new()),
            overlay_texts: RefCell::new(HashMap::new()),
            ronin_vocab: OnceCell::new(),
        })
    }

    // ========================================================================
    // Lazy Legacy v18 Lookups (indexed SQL + memoization)
    // ========================================================================

    fn legacy_cache(leg: &LegacyBackend) -> MutexGuard<'_, LegacyCache> {
        leg.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Map a legacy row to a [`NodeRecord`] exactly like the former eager loader did.
    fn legacy_convert(&self, ln: LegacyNodeRecord) -> LegacyNode {
        // A row whose file appeared after open (live WAL) maps to `FileId(0)`.
        let fid = self
            .file_path_to_id
            .get(&ln.file_path)
            .copied()
            .unwrap_or(FileId(0));
        let file = self.files.get(&fid);
        let is_test = file.is_some_and(|f| f.is_test);
        let is_generated = file.is_some_and(|f| f.is_generated);
        let mut flags = 0u32;
        if ln.is_exported {
            flags |= NODE_FLAG_EXPORTED;
        }
        if is_test {
            flags |= NODE_FLAG_TEST;
        }
        if is_generated {
            flags |= NODE_FLAG_GENERATED;
        }
        if ln.kind == NodeKind::Route || (ln.kind == NodeKind::Function && ln.name == "main") {
            flags |= NODE_FLAG_ENTRYPOINT;
        }
        let arity = ln
            .signature
            .as_deref()
            .map(estimate_arity_from_signature)
            .unwrap_or(255);
        LegacyNode {
            rec: NodeRecord {
                nid: NodeId(ln.rowid.max(1)),
                file_id: fid,
                pkg_id: PackageId::ROOT,
                kind: ln.kind,
                lang: pano_resolve::language_to_u8(&ln.language),
                flags,
                arity,
                start_line: ln.start_line,
                end_line: ln.end_line,
                name: ln.name,
                qualified_name: ln.qualified_name,
            },
            meta: Arc::new(LegacyMeta {
                signature: ln.signature,
                docstring: ln.docstring,
                is_exported: ln.is_exported,
            }),
        }
    }

    /// Cache fetched rows; returns their `NodeId`s in row order.
    fn legacy_cache_rows(&self, leg: &LegacyBackend, rows: Vec<LegacyNodeRecord>) -> Vec<NodeId> {
        let converted: Vec<LegacyNode> = rows.into_iter().map(|r| self.legacy_convert(r)).collect();
        let mut cache = Self::legacy_cache(leg);
        converted
            .into_iter()
            .map(|n| {
                let nid = n.rec.nid;
                cache.nodes.insert(nid, Some(n));
                nid
            })
            .collect()
    }

    fn legacy_node(&self, leg: &LegacyBackend, nid: NodeId) -> Option<LegacyNode> {
        if let Some(hit) = Self::legacy_cache(leg).nodes.get(&nid) {
            return hit.clone();
        }
        let node = leg
            .store
            .node_by_rowid(nid.raw())
            .ok()
            .flatten()
            .map(|r| self.legacy_convert(r));
        Self::legacy_cache(leg).nodes.insert(nid, node.clone());
        node
    }

    /// Every node id; caches every row once (only full-scan callers pay this).
    fn legacy_all_nids(&self, leg: &LegacyBackend) -> Vec<NodeId> {
        if let Some(all) = &Self::legacy_cache(leg).all_nids {
            return all.clone();
        }
        let rows = leg.store.read_nodes().unwrap_or_default();
        let mut nids = self.legacy_cache_rows(leg, rows);
        nids.sort_unstable();
        nids.dedup();
        Self::legacy_cache(leg).all_nids = Some(nids.clone());
        nids
    }

    /// Every node id without materializing rows.
    fn legacy_universe(leg: &LegacyBackend) -> Vec<NodeId> {
        leg.store
            .all_node_rowids()
            .unwrap_or_default()
            .into_iter()
            .map(|r| NodeId(r.max(1)))
            .collect()
    }

    fn legacy_neighbors(&self, leg: &LegacyBackend, nid: NodeId, forward: bool) -> Vec<AdjacentEdge> {
        {
            let cache = Self::legacy_cache(leg);
            let map = if forward { &cache.fwd } else { &cache.rev };
            if let Some(edges) = map.get(&nid) {
                return edges.clone();
            }
        }
        let rows = if forward {
            leg.store.edges_from(nid.raw())
        } else {
            leg.store.edges_to(nid.raw())
        }
        .unwrap_or_default();
        let mut edges = Vec::with_capacity(rows.len());
        let mut metas = Vec::new();
        for row in rows {
            let peer = NodeId(row.peer_rowid.max(1));
            edges.push(AdjacentEdge {
                peer,
                kind: row.kind,
                flags: row.flags,
                callsite_line: row.line,
                confidence: row.flags.provenance().default_confidence_u8(),
            });
            if let Some(meta_json) = row.metadata_json {
                let key = if forward {
                    (nid, peer, row.kind)
                } else {
                    (peer, nid, row.kind)
                };
                metas.push((key, parse_edge_annotation(None, Some(meta_json), None)));
            }
        }
        let mut cache = Self::legacy_cache(leg);
        for (key, ann) in metas {
            cache.edge_meta.insert(key, ann);
        }
        if forward {
            cache.fwd.insert(nid, edges.clone());
        } else {
            cache.rev.insert(nid, edges.clone());
        }
        edges
    }

    /// Exact `lower(name)` / `lower(qualified_name)` match (former `exact_index`).
    fn legacy_exact(&self, leg: &LegacyBackend, lower: &str) -> Vec<NodeId> {
        if lower.is_empty() {
            return Vec::new();
        }
        if let Some(hit) = Self::legacy_cache(leg).exact.get(lower) {
            return hit.clone();
        }
        let mut rows = leg.store.nodes_by_lower_name(lower).unwrap_or_default();
        if lower.contains(['/', ':', '.', '#', '\\']) {
            rows.extend(leg.store.nodes_by_lower_qualified(lower).unwrap_or_default());
        }
        let mut nids = self.legacy_cache_rows(leg, rows);
        nids.sort_unstable();
        nids.dedup();
        Self::legacy_cache(leg)
            .exact
            .insert(lower.to_string(), nids.clone());
        nids
    }

    /// Nodes whose `qualified_name` splits into segment `lower` (former `segment_index`).
    fn legacy_segment(&self, leg: &LegacyBackend, lower: &str) -> Vec<NodeId> {
        if lower.is_empty() {
            return Vec::new();
        }
        if let Some(hit) = Self::legacy_cache(leg).segment.get(lower) {
            return hit.clone();
        }
        let rows: Vec<LegacyNodeRecord> = leg
            .store
            .segment_candidates(lower, LEGACY_LOOKUP_CAP)
            .unwrap_or_default()
            .into_iter()
            .filter(|r| {
                split_identifier_segments(&r.qualified_name)
                    .iter()
                    .any(|s| s == lower)
            })
            .collect();
        let mut nids = self.legacy_cache_rows(leg, rows);
        nids.sort_unstable();
        nids.dedup();
        Self::legacy_cache(leg)
            .segment
            .insert(lower.to_string(), nids.clone());
        nids
    }

    /// Nodes whose lowercase `name` contains a `name_needles` entry or whose lowercase
    /// `qualified_name` contains a `qualified_needles` entry. Large databases try a
    /// `nodes_fts` prefix pass first, then an index-only `LIKE` scan for the remainder.
    fn legacy_substring(
        &self,
        leg: &LegacyBackend,
        name_needles: &[&str],
        qualified_needles: &[&str],
        limit: usize,
    ) -> Vec<NodeId> {
        let matches = |r: &LegacyNodeRecord| {
            let n = r.name.to_ascii_lowercase();
            let q = r.qualified_name.to_ascii_lowercase();
            name_needles.iter().any(|x| !x.is_empty() && n.contains(x))
                || qualified_needles.iter().any(|x| !x.is_empty() && q.contains(x))
        };
        let mut rows: Vec<LegacyNodeRecord> = Vec::new();
        if !leg.store.prefers_exact_scan() {
            let mut terms: Vec<&str> = name_needles
                .iter()
                .chain(qualified_needles)
                .copied()
                .filter(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_alphanumeric()))
                .collect();
            terms.sort_unstable();
            terms.dedup();
            let mut ids = Vec::new();
            for t in terms {
                ids.extend(
                    leg.store
                        .fts_rowids(&format!("{{name qualified_name}}: \"{t}\"*"), limit.saturating_mul(4))
                        .unwrap_or_default(),
                );
            }
            ids.sort_unstable();
            ids.dedup();
            rows = leg
                .store
                .nodes_by_rowids(&ids)
                .unwrap_or_default()
                .into_iter()
                .filter(|r| matches(r))
                .take(limit)
                .collect();
        }
        if rows.len() < limit {
            let exclude: Vec<u32> = rows.iter().map(|r| r.rowid).collect();
            rows.extend(
                leg.store
                    .nodes_containing(name_needles, qualified_needles, &exclude, limit - rows.len())
                    .unwrap_or_default(),
            );
        }
        self.legacy_cache_rows(leg, rows)
    }

    /// Every node of `fids`, pushed down to `nodes WHERE file_path = ?` on legacy.
    fn node_ids_in_files(&self, fids: &HashSet<FileId>) -> Vec<NodeId> {
        match &self.backend {
            EngineBackend::Legacy(leg) => {
                let mut out = Vec::new();
                for fid in fids {
                    if let Some(fe) = self.files.get(fid) {
                        let rows = leg.store.nodes_in_file(&fe.path, None).unwrap_or_default();
                        out.extend(self.legacy_cache_rows(leg, rows));
                    }
                }
                out.sort_unstable();
                out.dedup();
                out
            }
            EngineBackend::D1(_) => self
                .all_live_node_ids()
                .into_iter()
                .filter(|&nid| {
                    self.get_node(nid)
                        .is_some_and(|rec| fids.contains(&rec.file_id))
                })
                .collect(),
        }
    }

    /// Legacy arm of `file_content_bm25`: `(FileId, bm25)` from `file_content_fts`
    /// (best, i.e. lowest, bm25 first; FTS rowids are not file ids, so map by `file_path`).
    fn legacy_file_content_bm25(&self, fts_query: &str, limit: usize) -> Vec<(FileId, f64)> {
        let EngineBackend::Legacy(leg) = &self.backend else {
            return Vec::new();
        };
        leg.store
            .file_content_search(fts_query, limit)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(path, score)| self.file_path_to_id.get(&path).map(|&fid| (fid, score)))
            .collect()
    }

    /// Enclosing owner type names for candidate members, resolved per candidate file.
    fn legacy_enclosing_types(&self, leg: &LegacyBackend, cands: &[NodeId]) -> HashMap<NodeId, String> {
        let mut owners = HashMap::new();
        let mut containers_by_file: HashMap<FileId, Vec<NodeRecord>> = HashMap::new();
        for &nid in cands {
            let Some(rec) = self.get_node(nid) else {
                continue;
            };
            if !matches!(
                rec.kind,
                NodeKind::Method | NodeKind::Function | NodeKind::Field | NodeKind::Property
            ) {
                continue;
            }
            let containers = containers_by_file.entry(rec.file_id).or_insert_with(|| {
                let Some(fe) = self.files.get(&rec.file_id) else {
                    return Vec::new();
                };
                let rows = leg.store.containers_in_file(&fe.path).unwrap_or_default();
                rows.into_iter()
                    .map(|r| self.legacy_convert(r).rec)
                    .filter(|r| {
                        matches!(
                            r.kind,
                            NodeKind::Class
                                | NodeKind::Struct
                                | NodeKind::Interface
                                | NodeKind::Trait
                                | NodeKind::Protocol
                                | NodeKind::Enum
                        )
                    })
                    .collect()
            });
            let mut best: Option<(u32, &str)> = None;
            for c in containers.iter() {
                if c.nid != rec.nid && c.start_line <= rec.start_line && rec.end_line <= c.end_line {
                    let span = c.end_line.saturating_sub(c.start_line);
                    if best.is_none_or(|(bs, _)| span < bs) {
                        best = Some((span, c.name.as_str()));
                    }
                }
            }
            if let Some((_, owner_name)) = best {
                owners.insert(nid, owner_name.to_string());
            }
        }
        owners
    }

    // ========================================================================
    // Basic Metadata & Low-Level Accessors
    // ========================================================================

    #[must_use]
    pub fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    #[must_use]
    pub fn db_path(&self) -> &Path {
        match &self.backend {
            EngineBackend::D1(d1) => &d1.db_path,
            EngineBackend::Legacy(leg) => &leg.db_path,
        }
    }

    #[must_use]
    pub fn snapshot_epoch(&self) -> u64 {
        match &self.backend {
            EngineBackend::D1(d1) => d1.epoch,
            EngineBackend::Legacy(_) => 0,
        }
    }

    #[must_use]
    pub fn is_legacy_v18(&self) -> bool {
        matches!(self.backend, EngineBackend::Legacy(_))
    }

    #[must_use]
    pub fn is_read_only(&self) -> bool {
        match &self.backend {
            EngineBackend::D1(d1) => d1.is_read_only,
            EngineBackend::Legacy(_) => true,
        }
    }

    #[must_use]
    pub fn is_worktree_overlay(&self) -> bool {
        match &self.backend {
            EngineBackend::D1(d1) => d1.is_worktree_overlay,
            EngineBackend::Legacy(_) => false,
        }
    }

    #[must_use]
    pub fn freshness(&self) -> Freshness {
        Freshness {
            mode: if self.is_legacy_v18() || self.is_read_only() {
                FreshnessMode::ReadOnly
            } else {
                FreshnessMode::Fresh
            },
            sync_ms: 0.0,
            dirty_files_synced: 0,
            read_only: self.is_read_only(),
            legacy_compat: self.is_legacy_v18(),
            worktree_overlay: self.is_worktree_overlay(),
        }
    }

    #[must_use]
    pub fn stacked_graph(&self) -> Option<&StackedGraph> {
        match &self.backend {
            EngineBackend::D1(d1) => Some(&d1.stacked),
            EngineBackend::Legacy(_) => None,
        }
    }

    #[must_use]
    pub fn legacy_schema_version(&self) -> Option<u32> {
        match &self.backend {
            EngineBackend::D1(_) => None,
            EngineBackend::Legacy(leg) => Some(leg.store.schema_version()),
        }
    }

    #[must_use]
    pub fn node_count(&self) -> usize {
        match &self.backend {
            EngineBackend::D1(_) => self.all_live_node_ids().len(),
            EngineBackend::Legacy(leg) => leg.store.node_count() as usize,
        }
    }

    #[must_use]
    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    #[must_use]
    pub fn package_count(&self) -> usize {
        self.packages.len()
    }

    #[must_use]
    pub fn all_live_node_ids(&self) -> Vec<NodeId> {
        match &self.backend {
            EngineBackend::D1(d1) => d1.stacked.all_live_node_ids(),
            EngineBackend::Legacy(leg) => self.legacy_all_nids(leg),
        }
    }

    #[must_use]
    pub fn get_node(&self, nid: NodeId) -> Option<NodeRecord> {
        match &self.backend {
            EngineBackend::D1(d1) => d1.stacked.get_node(nid),
            EngineBackend::Legacy(leg) => self.legacy_node(leg, nid).map(|n| n.rec),
        }
    }

    #[must_use]
    pub fn get_file(&self, fid: FileId) -> Option<&FileEntry> {
        self.files.get(&fid)
    }

    #[must_use]
    pub fn file_entry(&self, fid: FileId) -> Option<&FileEntry> {
        self.files.get(&fid)
    }

    #[must_use]
    pub fn file_node_id(&self, fid: FileId) -> Option<NodeId> {
        match &self.backend {
            EngineBackend::D1(d1) => {
                if let Some(rec) = d1.delta_nodes.iter().find(|r| {
                    r.file_id == fid
                        && r.kind == NodeKind::File
                        && d1.stacked.contains_node(r.nid)
                }) {
                    return Some(rec.nid);
                }
                if let Ok(mut stmt) = d1
                    .db
                    .conn()
                    .prepare_cached("SELECT nid FROM nodes WHERE file_id = ?1 AND kind = ?2 LIMIT 4")
                {
                    if let Ok(rows) = stmt.query_map(
                        rusqlite::params![i64::from(fid.raw()), i64::from(NodeKind::File as u8)],
                        |r| r.get::<_, u32>(0),
                    ) {
                        for nid in rows.flatten().map(NodeId) {
                            if d1.stacked.contains_node(nid) {
                                return Some(nid);
                            }
                        }
                    }
                }
                for nid in d1.stacked.base().nids_matching_files(|f| f == fid) {
                    if d1.stacked.contains_node(nid)
                        && self.get_node(nid).is_some_and(|r| r.kind == NodeKind::File)
                    {
                        return Some(nid);
                    }
                }
                None
            }
            EngineBackend::Legacy(_) => {
                for nid in self.nodes_in_file_fast(fid, usize::MAX) {
                    if self.get_node(nid).is_some_and(|r| r.kind == NodeKind::File) {
                        return Some(nid);
                    }
                }
                None
            }
        }
    }

    #[must_use]
    pub fn file_by_path(&self, rel_path: &str) -> Option<&FileEntry> {
        let norm = normalize_rel_path(rel_path);
        self.file_path_to_id
            .get(&norm)
            .and_then(|fid| self.files.get(fid))
    }

    #[must_use]
    pub fn all_files(&self) -> Vec<&FileEntry> {
        let mut v: Vec<&FileEntry> = self.files.values().collect();
        v.sort_by(|a, b| a.path.cmp(&b.path));
        v
    }

    #[must_use]
    pub fn all_packages(&self) -> Vec<&PackageEntry> {
        let mut v: Vec<&PackageEntry> = self.packages.values().collect();
        v.sort_by_key(|a| a.pkg_id);
        v
    }

    #[must_use]
    pub fn get_package(&self, pkg_id: PackageId) -> Option<&PackageEntry> {
        self.packages.get(&pkg_id)
    }

    /// Return rich detail for a node, combining fast CSR data with SQLite metadata.
    #[must_use]
    pub fn get_node_detail(&self, nid: NodeId) -> Option<NodeDetail> {
        let mut detail = self.node_facts(nid)?;
        self.load_texts(&mut detail);
        Some(detail)
    }

    /// Fill the texts that [`Self::node_facts`] leaves out. Each call reads one database row.
    pub(crate) fn load_texts(&self, detail: &mut NodeDetail) {
        let nid = detail.nid;
        if nid.is_overlay() {
            let texts = self.overlay_texts(detail);
            if let Some(t) = texts.iter().find(|t| {
                t.start_line == detail.start_line
                    && t.kind == detail.kind
                    && t.qualified_name == detail.qualified_name
            }) {
                detail.signature = t.signature.clone();
                detail.docstring = t.docstring.clone();
                detail.decorators = t.decorators.clone();
            }
            if detail.kind == NodeKind::Route && detail.signature.is_none() {
                detail.signature = Some(detail.name.clone());
            }
            return;
        }
        match &self.backend {
            EngineBackend::D1(d1) => {
                let texts = d1
                    .db
                    .conn()
                    .prepare_cached(
                        "SELECT signature, docstring, decorators, return_type FROM nodes WHERE nid = ?1",
                    )
                    .and_then(|mut stmt| {
                        stmt.query_row([i64::from(nid.raw())], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                        })
                    });
                if let Ok(texts) = texts {
                    (detail.signature, detail.docstring, detail.decorators, detail.return_type) = texts;
                }
            }
            EngineBackend::Legacy(leg) => {
                if let Some(n) = self.legacy_node(leg, nid) {
                    detail.signature = n.meta.signature.clone();
                    detail.docstring = n.meta.docstring.clone();
                }
            }
        }
    }

    /// Texts of the symbols in the file of `detail`, read from the worktree. The database belongs to
    /// the main checkout and has no row for a symbol of the overlay.
    fn overlay_texts(&self, detail: &NodeDetail) -> Arc<Vec<SymbolTexts>> {
        if let Some(known) = self.overlay_texts.borrow().get(&detail.file_id) {
            return Arc::clone(known);
        }
        let abs = self
            .mapper
            .resolve_disk_path(&detail.file_path)
            .unwrap_or_else(|| self.repo_root.join(&detail.file_path));
        let source = self.source_file(&abs);
        let read_root = self
            .mapper
            .strip_overlay_prefix(&detail.file_path)
            .and_then(|_| self.mapper.overlay().map(|(_, wt)| wt))
            .unwrap_or_else(|| self.mapper.base_root());
        let texts = source.map(|s| {
            let local_rel = self
                .mapper
                .strip_overlay_prefix(&detail.file_path)
                .unwrap_or(&detail.file_path);
            symbol_texts(read_root, local_rel, s.text.as_bytes())
        });
        let texts = Arc::new(texts.unwrap_or_default());
        self.overlay_texts.borrow_mut().insert(detail.file_id, Arc::clone(&texts));
        texts
    }

    /// The decorators of every node that has some, in one scan. Legacy indexes store none.
    pub(crate) fn decorators_by_node(&self) -> HashMap<NodeId, String> {
        let EngineBackend::D1(d1) = &self.backend else {
            return HashMap::new();
        };
        d1.db
            .conn()
            .prepare("SELECT nid, decorators FROM nodes WHERE decorators IS NOT NULL")
            .and_then(|mut stmt| {
                stmt.query_map([], |r| Ok((NodeId(r.get(0)?), r.get(1)?)))?.collect()
            })
            .unwrap_or_default()
    }

    /// [`Self::get_node_detail`] without the texts that only the database holds (signature,
    /// docstring, decorators, return type). Reads the graph alone, so a traversal can filter first.
    pub(crate) fn node_facts(&self, nid: NodeId) -> Option<NodeDetail> {
        let rec = self.get_node(nid)?;
        let file_path = self
            .files
            .get(&rec.file_id)
            .map(|f| f.path.clone())
            .unwrap_or_default();
        let pkg_name = self
            .packages
            .get(&rec.pkg_id)
            .map(|p| p.name.clone())
            .unwrap_or_default();

        let is_test = (rec.flags & NODE_FLAG_TEST) != 0
            || self.files.get(&rec.file_id).is_some_and(|f| f.is_test);
        let is_generated = (rec.flags & NODE_FLAG_GENERATED) != 0
            || self.files.get(&rec.file_id).is_some_and(|f| f.is_generated);
        let is_exported = (rec.flags & NODE_FLAG_EXPORTED) != 0
            || matches!(&self.backend, EngineBackend::Legacy(l) if self.legacy_node(l, nid).is_some_and(|n| n.meta.is_exported));
        let is_entrypoint = (rec.flags & NODE_FLAG_ENTRYPOINT) != 0
            || rec.kind == NodeKind::Route
            || (rec.kind == NodeKind::Function && rec.name == "main");

        Some(NodeDetail {
            nid: rec.nid,
            file_id: rec.file_id,
            file_path,
            pkg_id: rec.pkg_id,
            pkg_name,
            kind: rec.kind,
            lang: rec.lang,
            flags: rec.flags,
            arity: rec.arity,
            start_line: rec.start_line,
            end_line: rec.end_line,
            name: rec.name,
            qualified_name: rec.qualified_name,
            signature: None,
            docstring: None,
            decorators: None,
            return_type: None,
            is_exported,
            is_test,
            is_generated,
            is_entrypoint,
        })
    }

    /// Forward neighbors combining CSR (`StackedGraph` or legacy) with persisted `observed_edges`.
    #[must_use]
    pub fn forward_neighbors(&self, nid: NodeId) -> Vec<AdjacentEdge> {
        let mut edges = match &self.backend {
            EngineBackend::D1(d1) => d1.stacked.forward_neighbors(nid),
            EngineBackend::Legacy(leg) => self.legacy_neighbors(leg, nid, true),
        };
        if let Some(obs_list) = self.observed_by_src.get(&nid) {
            for obs in obs_list {
                if let Some(existing) = edges
                    .iter_mut()
                    .find(|e| e.peer == obs.dst_nid && e.kind == EdgeKind::Calls)
                {
                    existing.flags.insert(EdgeFlags::OBSERVED);
                } else {
                    edges.push(AdjacentEdge {
                        peer: obs.dst_nid,
                        kind: EdgeKind::Calls,
                        flags: EdgeFlags::OBSERVED,
                        callsite_line: 0,
                        confidence: obs.confidence.clamp(1, 100),
                    });
                }
            }
        }
        edges
    }

    /// Reverse neighbors combining CSR (`StackedGraph` or legacy) with persisted `observed_edges`.
    #[must_use]
    pub fn reverse_neighbors(&self, nid: NodeId) -> Vec<AdjacentEdge> {
        let mut edges = match &self.backend {
            EngineBackend::D1(d1) => d1.stacked.reverse_neighbors(nid),
            EngineBackend::Legacy(leg) => self.legacy_neighbors(leg, nid, false),
        };
        if let Some(obs_list) = self.observed_by_dst.get(&nid) {
            for obs in obs_list {
                if let Some(existing) = edges
                    .iter_mut()
                    .find(|e| e.peer == obs.src_nid && e.kind == EdgeKind::Calls)
                {
                    existing.flags.insert(EdgeFlags::OBSERVED);
                } else {
                    edges.push(AdjacentEdge {
                        peer: obs.src_nid,
                        kind: EdgeKind::Calls,
                        flags: EdgeFlags::OBSERVED,
                        callsite_line: 0,
                        confidence: obs.confidence.clamp(1, 100),
                    });
                }
            }
        }
        edges
    }

    /// Lookup guard/synthesizer annotations for a specific edge.
    #[must_use]
    pub fn edge_annotation(
        &self,
        src: NodeId,
        dst: NodeId,
        kind: EdgeKind,
    ) -> Option<EdgeAnnotation> {
        match &self.backend {
            EngineBackend::D1(d1) => {
                if let Some(ann) = d1.overlay_edge_annotations.get(&(src, dst, kind)) {
                    return Some(ann.clone());
                }
                let row: Option<(Option<String>, String, Option<i64>)> = d1
                    .db
                    .conn()
                    .query_row(
                        "SELECT m.synth_by, m.metadata_json, m.registered_at
                         FROM edges e
                         JOIN edge_meta m ON m.meta_id = e.meta_id
                         WHERE e.src = ?1 AND e.dst = ?2 AND e.kind = ?3
                         LIMIT 1",
                        rusqlite::params![
                            i64::from(src.raw()),
                            i64::from(dst.raw()),
                            i64::from(kind as u8)
                        ],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()
                    .ok()
                    .flatten();
                row.map(|(synth_by, meta_json, reg_fid)| {
                    let reg_path = reg_fid
                        .and_then(|v| u32::try_from(v).ok())
                        .filter(|&fid| d1.is_live_main_file(FileId(fid)))
                        .and_then(|fid| self.files.get(&FileId(fid)))
                        .map(|f| f.path.clone());
                    parse_edge_annotation(synth_by, Some(meta_json), reg_path)
                })
            }
            EngineBackend::Legacy(leg) => {
                if let Some(ann) = Self::legacy_cache(leg).edge_meta.get(&(src, dst, kind)) {
                    return Some(ann.clone());
                }
                if !Self::legacy_cache(leg).fwd.contains_key(&src) {
                    let _ = self.legacy_neighbors(leg, src, true);
                }
                Self::legacy_cache(leg)
                    .edge_meta
                    .get(&(src, dst, kind))
                    .cloned()
            }
        }
    }

    /// All observed edges loaded from `panograph.db`.
    #[must_use]
    pub fn observed_edges_all(&self) -> &[ObservedEdgeInfo] {
        &self.observed_edges
    }

    /// Observed edges targeting `dst`.
    #[must_use]
    pub fn observed_for_target(&self, dst: NodeId) -> Vec<ObservedEdgeInfo> {
        self.observed_by_dst.get(&dst).cloned().unwrap_or_default()
    }

    /// Unresolved references originating from `from_nid`.
    #[must_use]
    pub fn unresolved_refs_for_node(&self, from_nid: NodeId) -> Vec<UnresolvedRefInfo> {
        let EngineBackend::D1(d1) = &self.backend else {
            return Vec::new();
        };
        let Ok(mut stmt) = d1.db.conn().prepare(
            "SELECT from_nid, file_id, reference_kind, line, reference_name, candidates
             FROM unresolved_refs WHERE from_nid = ?1",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([i64::from(from_nid.raw())], |r| {
            Ok(UnresolvedRefInfo {
                from_nid: NodeId(r.get::<_, u32>(0)?),
                file_id: FileId(r.get::<_, u32>(1)?),
                reference_kind: r.get::<_, u8>(2)?,
                line: r.get::<_, u32>(3)?,
                reference_name: r.get(4)?,
                candidates: r.get(5)?,
            })
        }) else {
            return Vec::new();
        };
        let mut out: Vec<UnresolvedRefInfo> = rows
            .filter_map(std::result::Result::ok)
            .filter(|u| d1.is_live_main_file(u.file_id))
            .collect();
        if let Some(meta) = d1.overlay_meta.as_ref() {
            for u in &meta.unresolved_refs {
                if u.from_nid == from_nid {
                    out.push(UnresolvedRefInfo {
                        from_nid: u.from_nid,
                        file_id: u.file_id,
                        reference_kind: u.reference_kind,
                        line: u.line,
                        reference_name: u.reference_name.clone(),
                        candidates: u.candidates.clone(),
                    });
                }
            }
        }
        out
    }

    /// Load all persisted contracts directly from `panograph.db` (zero disk scans).
    #[must_use]
    pub fn persisted_contracts(&self) -> Vec<PersistedContract> {
        let EngineBackend::D1(d1) = &self.backend else {
            return self.legacy_route_contracts();
        };
        let Ok(mut stmt) = d1.db.conn().prepare(
            "SELECT contract_pk, file_id, contract_type, key, role, seq_order, line,
                    pkg_id, nid, confidence, flags, source_tag, meta_json
             FROM contracts
             ORDER BY contract_type ASC, key ASC, COALESCE(seq_order, 0) ASC, file_id ASC, line ASC",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([], |r| {
            let file_id = FileId(r.get::<_, u32>(1)?);
            let ctype_raw = r.get::<_, u8>(2)?;
            let role_raw = r.get::<_, u8>(4)?;
            let nid_raw: Option<u32> = r.get(8)?;
            Ok(PersistedContract {
                contract_pk: r.get(0)?,
                file_id,
                file_path: self
                    .files
                    .get(&file_id)
                    .map(|f| f.path.clone())
                    .unwrap_or_default(),
                contract_type: ContractKind::from_u8(ctype_raw).unwrap_or(ContractKind::Http),
                key: r.get(3)?,
                role: ContractRole::from_u8(role_raw).unwrap_or(ContractRole::Producer),
                seq_order: r.get(5)?,
                line: r.get::<_, u32>(6)?,
                pkg_id: PackageId(r.get::<_, u32>(7)?),
                nid: nid_raw.map(NodeId),
                confidence: r.get::<_, u8>(9)?,
                flags: r.get::<_, u32>(10)?,
                source_tag: r.get(11)?,
                meta_json: r.get(12)?,
            })
        }) else {
            return Vec::new();
        };
        let mut out: Vec<PersistedContract> = rows
            .filter_map(std::result::Result::ok)
            .filter(|c| d1.is_live_main_file(c.file_id))
            .collect();
        if let Some(meta) = &d1.overlay_meta {
            let start_pk = out.iter().map(|c| c.contract_pk).max().unwrap_or(0) + 1;
            for (next_pk, c) in (start_pk..).zip(&meta.contracts) {
                out.push(PersistedContract {
                    contract_pk: next_pk,
                    file_id: c.file_id,
                    file_path: self
                        .files
                        .get(&c.file_id)
                        .map(|f| f.path.clone())
                        .unwrap_or_default(),
                    contract_type: c.contract_type,
                    key: c.key.clone(),
                    role: ContractRole::from_u8(c.role).unwrap_or(ContractRole::Producer),
                    seq_order: c.seq_order,
                    line: c.line,
                    pkg_id: c.pkg_id,
                    nid: c.nid,
                    confidence: c.confidence,
                    flags: c.flags,
                    source_tag: c.source_tag.clone(),
                    meta_json: c.meta_json.clone(),
                });
            }
            out.sort_by(|a, b| {
                (
                    a.contract_type as u8,
                    &a.key,
                    a.seq_order.unwrap_or(0),
                    a.file_id,
                    a.line,
                )
                    .cmp(&(
                        b.contract_type as u8,
                        &b.key,
                        b.seq_order.unwrap_or(0),
                        b.file_id,
                        b.line,
                    ))
            });
        }
        out
    }

    fn legacy_route_contracts(&self) -> Vec<PersistedContract> {
        let mut out = Vec::new();
        let mut pk = 1i64;
        for nid in self.route_node_ids() {
            if let Some(rec) = self.get_node(nid) {
                if rec.kind == NodeKind::Route {
                    let file_path = self
                        .files
                        .get(&rec.file_id)
                        .map(|f| f.path.clone())
                        .unwrap_or_default();
                    out.push(PersistedContract {
                        contract_pk: pk,
                        file_id: rec.file_id,
                        file_path,
                        contract_type: ContractKind::Http,
                        key: rec.name.clone(),
                        role: ContractRole::Producer,
                        seq_order: None,
                        line: rec.start_line,
                        pkg_id: rec.pkg_id,
                        nid: Some(rec.nid),
                        confidence: 90,
                        flags: 0,
                        source_tag: Some("legacy-route".to_string()),
                        meta_json: None,
                    });
                    pk += 1;
                }
            }
        }
        out
    }

    /// Compute a Roaring bitmap of live `NodeId`s for a [`BitmapTag`] & key.
    #[must_use]
    pub fn bitmap_for_tag(&self, tag: BitmapTag, key: u32) -> RoaringBitmap {
        let storage_key = match tag {
            BitmapTag::IsTest
            | BitmapTag::IsGenerated
            | BitmapTag::IsExported
            | BitmapTag::IsEntrypoint => 0,
            _ => key,
        };
        match &self.backend {
            EngineBackend::D1(d1) => {
                let mut bm = d1
                    .stacked
                    .base()
                    .bitmap(tag, storage_key)
                    .cloned()
                    .unwrap_or_default();
                // Remove tombstoned base nodes and include delta/overlay live nodes matching the tag.
                if d1.stacked.delta().is_some() || d1.stacked.overlay().is_some() {
                    let mut live_bm = RoaringBitmap::new();
                    for raw in bm.iter() {
                        if d1.stacked.contains_node(NodeId(raw)) {
                            live_bm.insert(raw);
                        }
                    }
                    for rec in &d1.delta_nodes {
                        if node_matches_bitmap_tag(rec, &self.files, tag, storage_key) {
                            live_bm.insert(rec.nid.raw());
                        }
                    }
                    bm = live_bm;
                }
                bm
            }
            EngineBackend::Legacy(leg) => {
                let mut bm = RoaringBitmap::new();
                match tag {
                    BitmapTag::NodeKind => {
                        if let Some(target_kind) = u8::try_from(storage_key)
                            .ok()
                            .and_then(NodeKind::from_u8)
                        {
                            let s = target_kind.as_str();
                            let cap = {
                                let mut chars = s.chars();
                                match chars.next() {
                                    Some(c) => {
                                        let mut out = c.to_ascii_uppercase().to_string();
                                        out.push_str(chars.as_str());
                                        out
                                    }
                                    None => String::new(),
                                }
                            };
                            let rowids = leg
                                .store
                                .rowids_by_kind(&[s, cap.as_str()])
                                .unwrap_or_default();
                            for r in rowids {
                                bm.insert(r.max(1));
                            }
                        }
                    }
                    BitmapTag::PackageId => {
                        if storage_key == PackageId::ROOT.raw() {
                            for nid in Self::legacy_universe(leg) {
                                bm.insert(nid.raw());
                            }
                        }
                    }
                    BitmapTag::Language => {
                        if let Ok(code) = u8::try_from(storage_key) {
                            let lang_name = language_code_to_name(code);
                            for r in leg.store.rowids_by_language(lang_name).unwrap_or_default() {
                                bm.insert(r.max(1));
                            }
                        }
                    }
                    BitmapTag::IsTest => {
                        let paths: HashSet<String> = self
                            .files
                            .values()
                            .filter(|f| f.is_test)
                            .map(|f| f.path.clone())
                            .collect();
                        for r in leg.store.rowids_in_file_paths(&paths).unwrap_or_default() {
                            bm.insert(r.max(1));
                        }
                    }
                    BitmapTag::IsGenerated => {
                        let paths: HashSet<String> = self
                            .files
                            .values()
                            .filter(|f| f.is_generated)
                            .map(|f| f.path.clone())
                            .collect();
                        for r in leg.store.rowids_in_file_paths(&paths).unwrap_or_default() {
                            bm.insert(r.max(1));
                        }
                    }
                    BitmapTag::IsExported => {
                        for r in leg.store.rowids_by_exported().unwrap_or_default() {
                            bm.insert(r.max(1));
                        }
                    }
                    BitmapTag::IsEntrypoint => {
                        for r in leg.store.rowids_by_entrypoint().unwrap_or_default() {
                            bm.insert(r.max(1));
                        }
                    }
                }
                bm
            }
        }
    }

    /// Build a Roaring bitmap of every live `NodeId` in the index.
    #[must_use]
    pub fn universe_bitmap(&self) -> RoaringBitmap {
        let mut bm = RoaringBitmap::new();
        match &self.backend {
            EngineBackend::D1(_) => {
                for nid in self.all_live_node_ids() {
                    bm.insert(nid.raw());
                }
            }
            EngineBackend::Legacy(leg) => {
                for nid in Self::legacy_universe(leg) {
                    bm.insert(nid.raw());
                }
            }
        }
        bm
    }

    /// The `MISSING:` line for names that the index does not have, with the closest names it has.
    #[must_use]
    pub fn missing_report(&self, names: &[String]) -> String {
        let mut out = format!("MISSING: {}\n", names.join(", "));
        let similar: Vec<String> = names.iter().flat_map(|n| self.similar_names(n)).collect();
        if !similar.is_empty() {
            out.push_str(&format!("  did you mean: {}\n", similar.join(", ")));
        }
        out
    }

    /// `name` is a symbol name, or a part of one, in any case style.
    fn is_part_of_a_name(&self, name: &str) -> bool {
        if !self.lookup_symbol_nodes(name).is_empty() {
            return true;
        }
        let fold = |s: &str| -> String {
            s.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_lowercase()).collect()
        };
        let wanted = fold(name);
        match &self.backend {
            EngineBackend::Legacy(leg) => {
                let lower = name.to_ascii_lowercase();
                !self.legacy_substring(leg, &[&lower, &wanted], &[&lower], 1).is_empty()
            }
            EngineBackend::D1(d1) => d1.stacked.has_live_name_containing_folded(&wanted),
        }
    }

    /// Up to three indexed names that differ from `name` by a typing mistake.
    #[must_use]
    pub fn similar_names(&self, name: &str) -> Vec<String> {
        let leaf = name.trim().rsplit([':', '.']).next().unwrap_or("").to_ascii_lowercase();
        if leaf.len() < 4 || leaf.contains(|c: char| !c.is_alphanumeric() && c != '_') {
            return Vec::new();
        }
        let max_distance = (leaf.len() / 4).min(3);
        let mut found: BTreeMap<String, (usize, Reverse<usize>)> = BTreeMap::new();
        for nid in self.all_live_node_ids() {
            let Some(rec) = self.get_node(nid) else { continue };
            if rec.name.len().abs_diff(leaf.len()) > max_distance
                || !is_definition_kind(rec.kind)
                || found.contains_key(&rec.name)
            {
                continue;
            }
            let distance = levenshtein(&leaf, &rec.name.to_ascii_lowercase());
            if distance <= max_distance {
                let users = self.reverse_neighbors(nid).len();
                found.insert(rec.name, (distance, Reverse(users)));
            }
        }
        let mut names: Vec<_> = found.into_iter().map(|(name, rank)| (rank, name)).collect();
        names.sort();
        names.into_iter().take(3).map(|(_, name)| name).collect()
    }

    /// Discovered nested git repositories indexed under an umbrella root.
    #[must_use]
    pub fn nested_repos(&self) -> &[NestedRepoEntry] {
        &self.nested_repos
    }

    /// Dual-root mapper routing prefix-mapped worktree overlay paths to `wt_root` and siblings
    /// to `base_root`.
    #[must_use]
    pub fn mapper(&self) -> &DualRootMapper {
        &self.mapper
    }

    /// Resolve a repo/umbrella-relative POSIX path to its verified on-disk path.
    #[must_use]
    pub fn resolve_disk_path(&self, file_path: &str) -> Option<PathBuf> {
        self.mapper.resolve_disk_path(file_path)
    }

    /// Match nested repo prefixes against an opt-in `repo:` pattern (`None` / `"."` = active
    /// caller repo; `"*"` / `"all"` = all nested repos; comma-separated globs/names/prefixes).
    #[must_use]
    pub fn match_repo_prefixes(
        &self,
        pat: Option<&str>,
        active_prefix: Option<&str>,
    ) -> Vec<String> {
        let raw = pat.map(str::trim).unwrap_or(".");
        if raw.is_empty() || raw == "." {
            return active_prefix
                .map(|p| vec![p.trim_matches('/').to_string()])
                .unwrap_or_default();
        }
        if raw == "*" || raw.eq_ignore_ascii_case("all") {
            return self.nested_repos.iter().map(|r| r.prefix.clone()).collect();
        }
        let mut out = BTreeSet::new();
        for token in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if token == "." {
                if let Some(p) = active_prefix {
                    out.insert(p.trim_matches('/').to_string());
                }
                continue;
            }
            if token == "*" || token.eq_ignore_ascii_case("all") {
                for nr in &self.nested_repos {
                    out.insert(nr.prefix.clone());
                }
                continue;
            }
            let lower = token.to_ascii_lowercase();
            let mut matched_any = false;
            for nr in &self.nested_repos {
                let p_low = nr.prefix.to_ascii_lowercase();
                let n_low = nr.name.to_ascii_lowercase();
                if glob_match(&lower, &n_low) || glob_match(&lower, &p_low) {
                    out.insert(nr.prefix.clone());
                    matched_any = true;
                }
            }
            if !matched_any {
                out.insert(token.trim_matches('/').to_string());
            }
        }
        out.into_iter().collect()
    }

    /// Resolve package IDs belonging to the given `repo:` pattern (`BitmapTag::PackageId`).
    #[must_use]
    pub fn package_ids_for_repo_pattern(
        &self,
        pat: Option<&str>,
        active_prefix: Option<&str>,
    ) -> Vec<PackageId> {
        let prefixes = self.match_repo_prefixes(pat, active_prefix);
        if prefixes.is_empty() {
            return Vec::new();
        }
        let mut out = BTreeSet::new();
        for pkg in self.packages.values() {
            for pfx in &prefixes {
                if pkg.root_path == *pfx
                    || pkg
                        .root_path
                        .strip_prefix(pfx.as_str())
                        .is_some_and(|r| r.starts_with('/'))
                {
                    out.insert(pkg.pkg_id);
                }
            }
        }
        out.into_iter().collect()
    }

    /// Resolve file IDs belonging to the given `repo:` pattern (used for legacy fallback and
    /// scoped hygiene/topology audits).
    #[must_use]
    pub fn file_ids_for_repo_pattern(
        &self,
        pat: Option<&str>,
        active_prefix: Option<&str>,
    ) -> HashSet<FileId> {
        let prefixes = self.match_repo_prefixes(pat, active_prefix);
        if prefixes.is_empty() {
            return HashSet::new();
        }
        let mut out = HashSet::new();
        for fe in self.files.values() {
            if prefixes.iter().any(|pfx| {
                fe.path
                    .strip_prefix(pfx.as_str())
                    .is_some_and(|r| r.starts_with('/'))
            }) {
                out.insert(fe.file_id);
            }
        }
        out
    }

    /// Read source lines resolving child-relative paths (`src/lib.rs` -> `<active_prefix>/src/lib.rs`)
    /// when `active_prefix` is set and the direct umbrella-relative path does not exist.
    #[must_use]
    pub fn read_source_lines_with_prefix(
        &self,
        file_path: &str,
        start_line: u32,
        end_line: u32,
        active_prefix: Option<&str>,
    ) -> Option<(String, Vec<(u32, String)>)> {
        if let Some(lines) = self.read_source_lines(file_path, start_line, end_line) {
            return Some((file_path.to_string(), lines));
        }
        let pfx = active_prefix?.trim_matches('/');
        if pfx.is_empty() || file_path.starts_with(&format!("{pfx}/")) {
            return None;
        }
        let candidate = format!("{pfx}/{file_path}");
        let lines = self.read_source_lines(&candidate, start_line, end_line)?;
        Some((candidate, lines))
    }

    /// Safely read 1-based inclusive source lines `[start_line..=end_line]` from a
    /// repo-relative file path. Returns `None` if the file is missing or escapes `repo_root`.
    #[must_use]
    pub fn read_source_lines(
        &self,
        file_path: &str,
        start_line: u32,
        end_line: u32,
    ) -> Option<Vec<(u32, String)>> {
        if file_path.is_empty() || file_path.starts_with('/') || file_path.contains("..") {
            return None;
        }
        let abs = self.mapper.resolve_disk_path(file_path)?;
        let source = self.source_file(&abs)?;
        let start = start_line.max(1);
        let end = end_line.max(start);
        let Some(&offset) = source.line_starts.get(start as usize - 1) else {
            return Some(Vec::new());
        };
        Some((start..=end).zip(source.text[offset..].lines().map(str::to_string)).collect())
    }

    /// The text of `path`, kept for the next symbol of the same file. An answer quotes the same few
    /// files many times. The size and the modification time are checked on each use, so an edited
    /// file is read again.
    fn source_file(&self, path: &Path) -> Option<Arc<SourceFile>> {
        let meta = fs::metadata(path).ok()?;
        let stamp = (meta.len(), meta.modified().ok()?);
        let mut sources = self.sources.borrow_mut();
        if let Some(known) = sources.get(path).filter(|s| s.stamp == stamp) {
            return Some(Arc::clone(known));
        }
        let text = fs::read_to_string(path).ok()?;
        let line_starts = std::iter::once(0)
            .chain(text.match_indices('\n').map(|(at, _)| at + 1))
            .filter(|&at| at < text.len())
            .collect();
        let source = Arc::new(SourceFile { stamp, text, line_starts });
        if sources.len() >= MAX_CACHED_SOURCES {
            sources.clear();
        }
        sources.insert(path.to_path_buf(), Arc::clone(&source));
        Some(source)
    }

    /// Resolve dirty or diff-range repository-relative file paths via git (or `delta.cg`).
    #[must_use]
    pub fn git_diff_files(&self, range: Option<&str>) -> Vec<String> {
        let mut paths = BTreeSet::new();
        let collect_in_dir = |dir: &Path, pfx: Option<&str>, out: &mut BTreeSet<String>| {
            let prepend = |p: String| {
                let norm = normalize_rel_path(&p);
                match pfx {
                    Some(prefix) => format!("{prefix}/{norm}"),
                    None => norm,
                }
            };
            if let Some(spec) = range {
                let trimmed = spec.trim();
                if trimmed.eq_ignore_ascii_case("staged") || trimmed.eq_ignore_ascii_case("cached")
                {
                    if let Some(lines) = run_git_lines(dir, &["diff", "--cached", "--name-only"]) {
                        for p in lines {
                            out.insert(prepend(p));
                        }
                    }
                } else if let Some(lines) = run_git_lines(dir, &["diff", "--name-only", trimmed]) {
                    for p in lines {
                        out.insert(prepend(p));
                    }
                }
            } else if let Some(lines) = run_git_lines(dir, &["status", "--porcelain"]) {
                for line in lines {
                    if line.len() >= 4 {
                        let raw = line[3..].trim();
                        let path_part = raw.rsplit(" -> ").next().unwrap_or(raw);
                        out.insert(prepend(path_part.trim_matches('"').to_string()));
                    }
                }
            }
        };

        if let Some((pfx, wt_root)) = self.mapper.overlay() {
            collect_in_dir(wt_root, Some(pfx), &mut paths);
        } else if !self.nested_repos.is_empty() && !self.repo_root.join(".git").exists() {
            for nr in &self.nested_repos {
                let nr_dir = self.repo_root.join(&nr.prefix);
                if nr_dir.is_dir() {
                    collect_in_dir(&nr_dir, Some(&nr.prefix), &mut paths);
                }
            }
        } else {
            collect_in_dir(&self.repo_root, None, &mut paths);
        }

        // Also include any files modified in delta/overlay if git returned nothing.
        if paths.is_empty() && range.is_none() {
            if let EngineBackend::D1(d1) = &self.backend {
                for rec in &d1.delta_nodes {
                    if let Some(fe) = self.files.get(&rec.file_id) {
                        paths.insert(fe.path.clone());
                    }
                }
            }
        }
        paths.into_iter().collect()
    }

    /// Run time-bounded (`<=25 ms`) demand-driven slicing for dynamic boundaries.
    #[must_use]
    pub fn demand_slice_boundaries(
        &self,
        seeds: &[NodeId],
        budget: Duration,
    ) -> Vec<DynamicBoundary> {
        if seeds.is_empty() {
            return Vec::new();
        }
        let mut dynamic_seeds = Vec::new();
        let mut seed_reasons: HashMap<NodeId, String> = HashMap::new();

        for &nid in seeds {
            let Some(rec) = self.get_node(nid) else {
                continue;
            };
            let fwd = self.forward_neighbors(nid);
            let has_dynamic_edge = fwd.iter().any(|e| e.flags.contains(EdgeFlags::DYNAMIC));
            let is_abstract_or_iface = matches!(
                rec.kind,
                NodeKind::Interface | NodeKind::Trait | NodeKind::Protocol
            ) || (rec.flags & NODE_FLAG_ABSTRACT) != 0;
            let unres = self.unresolved_refs_for_node(nid);

            if has_dynamic_edge || is_abstract_or_iface || !unres.is_empty() {
                dynamic_seeds.push(nid);
                let reason = if is_abstract_or_iface {
                    format!("abstract/interface dispatch on `{}`", rec.qualified_name)
                } else if has_dynamic_edge {
                    format!("dynamic dispatch edge from `{}`", rec.qualified_name)
                } else {
                    format!(
                        "{} unresolved dynamic reference(s) in `{}`",
                        unres.len(),
                        rec.qualified_name
                    )
                };
                seed_reasons.insert(nid, reason);
            }
        }

        if dynamic_seeds.is_empty() {
            return Vec::new();
        }

        let effective_budget = budget.min(DEFAULT_SLICE_BUDGET);
        match &self.backend {
            EngineBackend::D1(d1) => {
                let slice = demand_slice(&d1.stacked, &dynamic_seeds, effective_budget);
                let mut by_seed: BTreeMap<NodeId, Vec<SliceCandidate>> = BTreeMap::new();
                for cand in slice.candidates {
                    by_seed.entry(cand.seed).or_default().push(cand);
                }
                let mut out = Vec::new();
                for nid in dynamic_seeds {
                    let Some(rec) = self.get_node(nid) else {
                        continue;
                    };
                    let file_path = self
                        .files
                        .get(&rec.file_id)
                        .map(|f| f.path.clone())
                        .unwrap_or_default();
                    let candidates = by_seed.remove(&nid).unwrap_or_default();
                    out.push(DynamicBoundary {
                        at_nid: nid,
                        at_symbol: rec.qualified_name,
                        file_path,
                        line: rec.start_line,
                        reason: seed_reasons.remove(&nid).unwrap_or_default(),
                        candidates,
                        elapsed_us: slice.elapsed.as_micros() as u64,
                        budget_exhausted: slice.budget_exhausted,
                    });
                }
                out
            }
            EngineBackend::Legacy(_) => {
                let start = Instant::now();
                let mut out = Vec::new();
                for nid in dynamic_seeds {
                    if start.elapsed() >= effective_budget {
                        break;
                    }
                    let Some(rec) = self.get_node(nid) else {
                        continue;
                    };
                    let file_path = self
                        .files
                        .get(&rec.file_id)
                        .map(|f| f.path.clone())
                        .unwrap_or_default();
                    let mut cands = Vec::new();
                    for e in self.reverse_neighbors(nid) {
                        if matches!(
                            e.kind,
                            EdgeKind::Implements | EdgeKind::Extends | EdgeKind::Overrides
                        ) {
                            if let Some(sub) = self.get_node(e.peer) {
                                cands.push(SliceCandidate {
                                    nid: sub.nid,
                                    seed: nid,
                                    confidence: 85,
                                    name: sub.name,
                                    qualified_name: sub.qualified_name,
                                    provenance: pano_resolve::SliceProvenance::SubtypeDispatch {
                                        interface_nid: nid,
                                        impl_type_nid: sub.nid,
                                        depth: 1,
                                    },
                                });
                            }
                        }
                    }
                    out.push(DynamicBoundary {
                        at_nid: nid,
                        at_symbol: rec.qualified_name,
                        file_path,
                        line: rec.start_line,
                        reason: seed_reasons.remove(&nid).unwrap_or_default(),
                        candidates: cands,
                        elapsed_us: start.elapsed().as_micros() as u64,
                        budget_exhausted: start.elapsed() >= effective_budget,
                    });
                }
                out
            }
        }
    }

    // ========================================================================
    // Symbol / Literal Lookup Helpers
    // ========================================================================

    /// Lookup exact/segment/prefix matches for a symbol pattern (`sym:<name>`).
    #[must_use]
    pub fn lookup_symbol_nodes(&self, pattern: &str) -> Vec<NodeId> {
        let trimmed = pattern.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }
        let lower = trimmed.to_ascii_lowercase();
        let mut seen = BTreeSet::new();

        if trimmed.contains('*') || trimmed.contains('?') {
            match &self.backend {
                EngineBackend::D1(_) => {
                    for nid in self.all_live_node_ids() {
                        if let Some(rec) = self.get_node(nid) {
                            if glob_match(&lower, &rec.name.to_ascii_lowercase())
                                || glob_match(&lower, &rec.qualified_name.to_ascii_lowercase())
                            {
                                seen.insert(nid);
                            }
                        }
                    }
                }
                EngineBackend::Legacy(leg) => {
                    let rows = leg.store.nodes_matching_glob(&lower).unwrap_or_default();
                    let filtered: Vec<LegacyNodeRecord> = rows
                        .into_iter()
                        .filter(|r| {
                            glob_match(&lower, &r.name.to_ascii_lowercase())
                                || glob_match(&lower, &r.qualified_name.to_ascii_lowercase())
                        })
                        .collect();
                    for nid in self.legacy_cache_rows(leg, filtered) {
                        seen.insert(nid);
                    }
                }
            }
            return seen.into_iter().collect();
        }

        let words = split_identifier_words_ordered(trimmed);
        let snake = words.join("_");
        let compact = words.concat();

        match &self.backend {
            EngineBackend::D1(d1) => {
                for nid in d1.stacked.base().lookup_exact(&lower) {
                    if d1.stacked.contains_node(nid) {
                        seen.insert(nid);
                    }
                }
                for variant in [&snake, &compact] {
                    if !variant.is_empty() && variant != &lower {
                        for nid in d1.stacked.base().lookup_exact(variant) {
                            if d1.stacked.contains_node(nid) {
                                seen.insert(nid);
                            }
                        }
                    }
                }
                for nid in d1.stacked.base().lookup_segment(&lower) {
                    if d1.stacked.contains_node(nid) {
                        seen.insert(nid);
                    }
                }
                // Check delta/overlay additions too (filtering out tombstoned nodes),
                // matching `base.lookup_exact` + `base.lookup_segment` identically.
                for rec in &d1.delta_nodes {
                    if !d1.stacked.contains_node(rec.nid) {
                        continue;
                    }
                    let n_low = rec.name.to_ascii_lowercase();
                    let q_low = rec.qualified_name.to_ascii_lowercase();
                    if n_low == lower
                        || q_low == lower
                        || (!snake.is_empty() && n_low == snake)
                        || (!compact.is_empty() && n_low == compact)
                        || pano_storage::split_identifier_segments(&rec.name)
                            .iter()
                            .chain(
                                pano_storage::split_identifier_segments(&rec.qualified_name).iter(),
                            )
                            .any(|seg| seg == &lower)
                    {
                        seen.insert(rec.nid);
                    }
                }
                // Qualified suffix match (`Class.method` or `Mod::fn`) if exact FST missed separator variant.
                if seen.is_empty() && (trimmed.contains('.') || trimmed.contains("::")) {
                    let norm_dot = lower.replace("::", ".");
                    let norm_colon = lower.replace('.', "::");
                    for nid in self.all_live_node_ids() {
                        if let Some(rec) = self.get_node(nid) {
                            let q = rec.qualified_name.to_ascii_lowercase();
                            if q == norm_dot
                                || q == norm_colon
                                || q.ends_with(&format!(".{norm_dot}"))
                                || q.ends_with(&format!("::{norm_colon}"))
                            {
                                seen.insert(nid);
                            }
                        }
                    }
                }
                // FTS fallback when exact+segment returned nothing.
                if seen.is_empty() {
                    if let Ok(fts_nids) = d1.db.search_nodes_fts(&sanitize_fts_query(trimmed), 40) {
                        for nid in fts_nids {
                            if d1.stacked.contains_node(nid) {
                                seen.insert(nid);
                            }
                        }
                    }
                    // Worktree overlay nodes (Bit-31) are only absent from SQLite `nodes_fts`
                    // when no `overlay.db` was built; skip manual fallback when `overlay.db`
                    // already indexes all overlay nodes so worktree matches fresh `index` 100%.
                    if !d1.has_overlay_db && d1.is_worktree_overlay && !lower.is_empty() {
                        let fts_word_match = |haystack: &str, needle: &str| -> bool {
                            !needle.is_empty()
                                && haystack
                                    .split(|c: char| !c.is_alphanumeric())
                                    .any(|w| w == needle)
                        };
                        for rec in &d1.delta_nodes {
                            if !rec.nid.is_overlay() || !d1.stacked.contains_node(rec.nid) {
                                continue;
                            }
                            let n_low = rec.name.to_ascii_lowercase();
                            let q_low = rec.qualified_name.to_ascii_lowercase();
                            let mut hit = fts_word_match(&n_low, &lower)
                                || fts_word_match(&q_low, &lower)
                                || (!snake.is_empty()
                                    && (fts_word_match(&n_low, &snake)
                                        || fts_word_match(&q_low, &snake)))
                                || (!compact.is_empty()
                                    && (fts_word_match(&n_low, &compact)
                                        || fts_word_match(&q_low, &compact)));
                            if !hit
                                && let Some(detail) = self.get_node_detail(rec.nid)
                            {
                                for field in [detail.signature, detail.docstring].into_iter().flatten()
                                {
                                    let f_low = field.to_ascii_lowercase();
                                    if fts_word_match(&f_low, &lower)
                                        || (!snake.is_empty() && fts_word_match(&f_low, &snake))
                                        || (!compact.is_empty() && fts_word_match(&f_low, &compact))
                                    {
                                        hit = true;
                                        break;
                                    }
                                }
                            }
                            if hit {
                                seen.insert(rec.nid);
                            }
                        }
                    }
                }
            }
            EngineBackend::Legacy(leg) => {
                for nid in self.legacy_exact(leg, &lower) {
                    seen.insert(nid);
                }
                for variant in [&snake, &compact] {
                    if !variant.is_empty() && variant != &lower {
                        for nid in self.legacy_exact(leg, variant) {
                            seen.insert(nid);
                        }
                    }
                }
                for nid in self.legacy_segment(leg, &lower) {
                    seen.insert(nid);
                }
                if seen.is_empty() {
                    let norm_dot = lower.replace("::", ".");
                    let norm_colon = lower.replace('.', "::");
                    let name_needles = [lower.as_str(), snake.as_str(), compact.as_str()];
                    let qual_needles = [norm_dot.as_str(), norm_colon.as_str()];
                    for nid in self.legacy_substring(
                        leg,
                        &name_needles,
                        &qual_needles,
                        LEGACY_LOOKUP_CAP,
                    ) {
                        seen.insert(nid);
                    }
                }
            }
        }

        seen.into_iter().collect()
    }

    /// Search for error messages, config keys, or literal tokens via `file_content_fts`
    /// (`literals` + `body_tokens`), `contracts`, and `object_members_fts`.
    #[must_use]
    /// Scan `fid` on disk (bounded to `<= 2 MiB`) for `needle`, preferring exact-case code lines
    /// over comments, and map the matching line back to its tightest enclosing symbol.
    fn resolve_literal_in_file(
        &self,
        fid: FileId,
        needle: &str,
    ) -> Option<(u32, String, Option<NodeRecord>)> {
        let fe = self.files.get(&fid)?;
        if fe.size > 2_000_000 {
            return None;
        }
        let full = self.mapper.resolve_disk_path(&fe.path)?;
        let text = fs::read_to_string(&full).ok()?;
        let lower = needle.to_ascii_lowercase();
        let mut best: Option<(u8, u32, String)> = None;
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let exact = line.contains(needle);
            let ci = exact || line.to_ascii_lowercase().contains(&lower);
            if !ci {
                continue;
            }
            let is_comment = trimmed.starts_with("//")
                || trimmed.starts_with('#')
                || trimmed.starts_with('*')
                || trimmed.starts_with("/*")
                || trimmed.starts_with("--")
                || trimmed.starts_with("\"\"\"")
                || trimmed.starts_with("'''");
            let rank = match (is_comment, exact) {
                (false, true) => 0u8,
                (false, false) => 1u8,
                (true, true) => 2u8,
                (true, false) => 3u8,
            };
            let ln = (idx + 1) as u32;
            if best.as_ref().is_none_or(|(br, _, _)| rank < *br) {
                best = Some((rank, ln, trimmed.to_string()));
                if rank == 0 {
                    break;
                }
            }
        }
        let (_, ln, snippet) = best?;
        let enclosing = self.find_enclosing_node(fid, ln);
        Some((ln, snippet, enclosing))
    }

    fn file_node_id_for_file(&self, fid: FileId) -> Option<NodeId> {
        self.file_node_id(fid)
            .or_else(|| self.nodes_in_file_fast(fid, 1).into_iter().next())
    }

    pub fn search_literals(&self, literal: &str, limit: usize) -> Vec<LiteralHit> {
        let needle = literal.trim();
        if needle.is_empty() {
            return Vec::new();
        }
        let mut hits = Vec::new();
        let mut seen_files: HashSet<FileId> = HashSet::new();

        let mut base_indexed_hit = false;
        match &self.backend {
            EngineBackend::D1(d1) => {
            let fts_q = sanitize_fts_query(needle);
            if !fts_q.is_empty() {
                if let Ok(mut stmt) = d1.db.conn().prepare(
                    "SELECT rowid, file_path, literals, body_tokens
                     FROM file_content_fts
                     WHERE file_content_fts MATCH ?1
                     ORDER BY bm25(file_content_fts, 0.0, 0.5, 2.0, 1.0, 1.0)
                     LIMIT ?2",
                ) {
                    if let Ok(rows) = stmt.query_map(rusqlite::params![fts_q, (limit * 4) as i64], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Option<String>>(2)?,
                            r.get::<_, Option<String>>(3)?,
                        ))
                    }) {
                        for row in rows.flatten() {
                            if hits.len() >= limit {
                                break;
                            }
                            let fid = FileId(row.0 as u32);
                            if !d1.is_live_fts_file(fid) || !seen_files.insert(fid) {
                                continue;
                            }
                            base_indexed_hit = true;
                            if let Some((ln, snippet, enclosing)) =
                                self.resolve_literal_in_file(fid, needle)
                            {
                                let nid = enclosing
                                    .as_ref()
                                    .map(|r| r.nid)
                                    .or_else(|| self.file_node_id_for_file(fid));
                                hits.push(LiteralHit {
                                    file_id: fid,
                                    file_path: row.1,
                                    nid,
                                    symbol_name: enclosing.map(|r| r.qualified_name),
                                    line: ln,
                                    snippet,
                                });
                            } else {
                                let snippet = extract_literal_snippet(
                                    needle,
                                    row.2.as_deref().unwrap_or(""),
                                    row.3.as_deref().unwrap_or(""),
                                );
                                hits.push(LiteralHit {
                                    file_id: fid,
                                    file_path: row.1,
                                    nid: self.file_node_id_for_file(fid),
                                    symbol_name: None,
                                    line: 1,
                                    snippet,
                                });
                            }
                        }
                    }
                }
            }

            // Scan modified/added worktree overlay files on disk ONLY when `overlay.db` is
            // absent (when `has_overlay_db` is true, `file_content_fts` already indexes them,
            // and running a raw substring scan here would produce extra non-FTS hits on
            // compound identifiers like `"sigmaX"`).
            if !d1.has_overlay_db && d1.is_worktree_overlay && hits.len() < limit {
                let mut overlay_fids: Vec<FileId> =
                    d1.overlay_added_files.iter().copied().collect();
                overlay_fids.sort_unstable();
                for fid in overlay_fids {
                    if hits.len() >= limit {
                        break;
                    }
                    if !seen_files.insert(fid) {
                        continue;
                    }
                    let Some(fentry) = self.files.get(&fid) else {
                        continue;
                    };
                    if let Some((ln, snippet, enclosing)) =
                        self.resolve_literal_in_file(fid, needle)
                    {
                        let nid = enclosing
                            .as_ref()
                            .map(|r| r.nid)
                            .or_else(|| self.file_node_id_for_file(fid));
                        hits.push(LiteralHit {
                            file_id: fid,
                            file_path: fentry.path.clone(),
                            nid,
                            symbol_name: enclosing.map(|r| r.qualified_name),
                            line: ln,
                            snippet,
                        });
                    }
                }
            }

            // Also scan persisted contracts (env keys, HTTP routes, SQL table keys).
            let lower = needle.to_ascii_lowercase();
            for c in self.persisted_contracts() {
                if hits.len() >= limit {
                    break;
                }
                if c.key.to_ascii_lowercase().contains(&lower) {
                    base_indexed_hit = true;
                    let sym_name = c.nid.and_then(|n| self.get_node(n)).map(|r| r.qualified_name);
                    hits.push(LiteralHit {
                        file_id: c.file_id,
                        file_path: c.file_path,
                        nid: c.nid,
                        symbol_name: sym_name,
                        line: c.line,
                        snippet: format!("contract:{}:{}", c.contract_type.as_str(), c.key),
                    });
                }
            }

            // Also scan object_members_fts for literal/config keys.
            if !fts_q.is_empty() && hits.len() < limit {
                if let Ok(mut stmt) = d1.db.conn().prepare(
                    "SELECT rowid, names FROM object_members_fts WHERE object_members_fts MATCH ?1 LIMIT ?2",
                ) {
                    if let Ok(rows) = stmt.query_map(rusqlite::params![fts_q, limit as i64], |r| {
                        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                    }) {
                        for (raw_nid, names) in rows.flatten() {
                            if hits.len() >= limit {
                                break;
                            }
                            let nid = NodeId(raw_nid as u32);
                            if let Some(rec) = self.get_node(nid) {
                                base_indexed_hit = true;
                                let file_path = self
                                    .files
                                    .get(&rec.file_id)
                                    .map(|f| f.path.clone())
                                    .unwrap_or_default();
                                hits.push(LiteralHit {
                                    file_id: rec.file_id,
                                    file_path,
                                    nid: Some(nid),
                                    symbol_name: Some(rec.qualified_name),
                                    line: rec.start_line,
                                    snippet: names,
                                });
                            }
                        }
                    }
                }
            }
            }
            EngineBackend::Legacy(leg) => {
                let fts_q = sanitize_fts_query(needle);
                if leg.store.has_file_content_fts() && !fts_q.is_empty() {
                    for (file_path, _bm25) in
                        leg.store.file_content_search(&fts_q, limit).unwrap_or_default()
                    {
                        if hits.len() >= limit {
                            break;
                        }
                        let Some(&fid) = self.file_path_to_id.get(&file_path) else {
                            continue;
                        };
                        if !seen_files.insert(fid) {
                            continue;
                        }
                        base_indexed_hit = true;
                        if let Some((ln, snippet, enclosing)) =
                            self.resolve_literal_in_file(fid, needle)
                        {
                            let nid = enclosing
                                .as_ref()
                                .map(|r| r.nid)
                                .or_else(|| self.file_node_id_for_file(fid));
                            hits.push(LiteralHit {
                                file_id: fid,
                                file_path,
                                nid,
                                symbol_name: enclosing.map(|r| r.qualified_name),
                                line: ln,
                                snippet,
                            });
                        } else {
                            hits.push(LiteralHit {
                                file_id: fid,
                                file_path,
                                nid: self.file_node_id_for_file(fid),
                                symbol_name: None,
                                line: 1,
                                snippet: needle.to_string(),
                            });
                        }
                    }
                }
            }
        }

        // Fallback: substring scan on indexed source files if FTS returned nothing
        // (skip full disk scan on large legacy repos that already have `file_content_fts`).
        let skip_disk_scan = matches!(
            &self.backend,
            EngineBackend::Legacy(leg) if leg.store.has_file_content_fts() && self.files.len() > 256
        );
        if !base_indexed_hit && !skip_disk_scan {
            // Infix / non-FTS fallback: scan all live files in canonical sorted path order so
            // linked worktrees return the exact same files and order as a fresh index rather than
            // stopping after only overlay-modified files.
            hits.clear();
            let lower = needle.to_ascii_lowercase();
            let root = &self.repo_root;
            // The first line of each file that holds the text. Chunks keep the early stop.
            for files in self.all_files().chunks(512) {
                if hits.len() >= limit {
                    break;
                }
                let found = parallel::filter_map(files, |&fe| {
                    let text = fs::read_to_string(root.join(&fe.path)).ok()?;
                    let at = text.to_ascii_lowercase().find(&lower)?;
                    let index = text[..at].matches('\n').count();
                    Some((fe, index as u32 + 1, text.lines().nth(index)?.trim().to_string()))
                });
                for (fe, line, snippet) in found {
                    let enclosing = self.find_enclosing_node(fe.file_id, line);
                    hits.push(LiteralHit {
                        file_id: fe.file_id,
                        file_path: fe.path.clone(),
                        nid: enclosing.as_ref().map(|r| r.nid),
                        symbol_name: enclosing.map(|r| r.qualified_name),
                        line,
                        snippet,
                    });
                }
            }
        }

        hits.truncate(limit);
        hits
    }

    /// Search `nodes_fts` with BM25 column weights (`name` 3x, `qualified_name` 2x,
    /// `docstring` 1x, `signature` 1x) for an FTS5 query, optionally pushing a `file_path`
    /// prefix predicate straight into SQLite.
    #[must_use]
    pub fn nodes_fts_bm25_scoped(
        &self,
        fts_query: &str,
        path_prefix: Option<&str>,
        limit: usize,
    ) -> Vec<NodeId> {
        let mut out = Vec::new();
        match &self.backend {
            EngineBackend::D1(d1) => {
                if let Some(prefix) = path_prefix {
                    let like_pat = format!("{prefix}%");
                    let Ok(mut stmt) = d1.db.conn().prepare_cached(
                        "SELECT n.nid FROM nodes_fts
                         JOIN nodes n ON n.nid = nodes_fts.rowid
                         JOIN files f ON f.file_id = n.file_id
                         WHERE nodes_fts MATCH ?1 AND f.path LIKE ?2
                         ORDER BY ROUND(bm25(nodes_fts, 3.0, 2.0, 1.0, 1.0), 6) ASC, f.path ASC, n.start_line ASC, n.qualified_name ASC
                         LIMIT ?3",
                    ) else {
                        return out;
                    };
                    let Ok(rows) =
                        stmt.query_map(rusqlite::params![fts_query, like_pat, limit as i64], |r| {
                            r.get::<_, i64>(0)
                        })
                    else {
                        return out;
                    };
                    for raw in rows.flatten() {
                        if let Ok(id) = u32::try_from(raw) {
                            let nid = NodeId(id);
                            if d1.stacked.contains_node(nid) {
                                out.push(nid);
                            }
                        }
                    }
                    return out;
                }
                let Ok(mut stmt) = d1.db.conn().prepare_cached(
                    "SELECT n.nid FROM nodes_fts
                     JOIN nodes n ON n.nid = nodes_fts.rowid
                     JOIN files f ON f.file_id = n.file_id
                     WHERE nodes_fts MATCH ?1
                     ORDER BY ROUND(bm25(nodes_fts, 3.0, 2.0, 1.0, 1.0), 6) ASC, f.path ASC, n.start_line ASC, n.qualified_name ASC
                     LIMIT ?2",
                ) else {
                    return out;
                };
                let Ok(rows) = stmt.query_map(rusqlite::params![fts_query, limit as i64], |r| {
                    r.get::<_, i64>(0)
                }) else {
                    return out;
                };
                for raw in rows.flatten() {
                    if let Ok(id) = u32::try_from(raw) {
                        let nid = NodeId(id);
                        if d1.stacked.contains_node(nid) {
                            out.push(nid);
                        }
                    }
                }
            }
            EngineBackend::Legacy(leg) => {
                let res = match path_prefix {
                    Some(prefix) => leg.store.fts_rowids_with_path_prefix(fts_query, prefix, limit),
                    None => leg.store.fts_rowids(fts_query, limit),
                };
                if let Ok(rids) = res {
                    for rid in rids {
                        out.push(NodeId(rid));
                    }
                }
            }
        }
        out
    }

    /// Search `nodes_fts` with BM25 column weights (`name` 3x, `qualified_name` 2x,
    /// `docstring` 1x, `signature` 1x) for an FTS5 query.
    #[must_use]
    pub fn nodes_fts_bm25(&self, fts_query: &str, limit: usize) -> Vec<NodeId> {
        self.nodes_fts_bm25_scoped(fts_query, None, limit)
    }

    /// Derive lowercase project/repo name tokens from `repo_root` and indexed packages so
    /// multi-word questions naming the project (`How does <Project> handle X?`) don't let
    /// the project name drown out the actual concept tokens.
    fn project_name_tokens(&self) -> HashSet<String> {
        const GENERIC: &[&str] = &[
            "root", "src", "lib", "app", "pkg", "core", "main", "api", "cli", "web", "server",
            "client", "common", "shared", "internal", "packages", "crates", "work", "repo",
            "test", "tests", "ext", "code", "project",
        ];
        let mut out = HashSet::new();
        let mut add_words = |raw: &str, split_subwords: bool| {
            let low = raw.to_ascii_lowercase();
            let compact: String = low.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
            if compact.len() >= 3 && !GENERIC.contains(&compact.as_str()) {
                out.insert(compact);
            }
            if split_subwords {
                for w in split_identifier_words_ordered(raw) {
                    if w.len() >= 3 && !GENERIC.contains(&w.as_str()) {
                        out.insert(w);
                    }
                }
            }
        };
        if let Some(name) = self.repo_root.file_name().and_then(|s| s.to_str()) {
            add_words(name, true);
        }
        // Only register the full compact root package name (not sub-words like `connect` in
        // `talotrace-connect` or `extra` in `axum-extra`, and never nested subpackage/wrapper
        // names like `@talotrace/connect` under `npm/launcher`) so subcommand/component nouns
        // are never blacklisted as project-wide noise tokens.
        for pkg in self.packages.values().filter(|p| p.root_path.is_empty()) {
            add_words(&pkg.name, false);
        }
        out
    }

    /// Rank files by BM25 over their body text (`file_content_fts`) for an FTS5 query.
    ///
    /// Columns are weighted so identifier words (`split_names`) count more than imports.
    /// Returns `(file_id, bm25)` pairs, best first (lower bm25 is better).
    #[must_use]
    pub fn file_content_bm25(&self, fts_query: &str, limit: usize) -> Vec<(FileId, f64)> {
        let mut out = Vec::new();
        match &self.backend {
            EngineBackend::D1(d1) => {
                let Ok(mut stmt) = d1.db.conn().prepare_cached(
                    "SELECT rowid, bm25(file_content_fts, 0.0, 0.5, 2.0, 1.0, 1.0) AS r
                     FROM file_content_fts WHERE file_content_fts MATCH ?1
                     ORDER BY ROUND(r, 6) ASC, file_path ASC LIMIT ?2",
                ) else {
                    return out;
                };
                let Ok(rows) = stmt.query_map(rusqlite::params![fts_query, limit as i64], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, f64>(1)?))
                }) else {
                    return out;
                };
                for (raw, score) in rows.flatten() {
                    let Ok(id) = u32::try_from(raw) else {
                        continue;
                    };
                    let fid = FileId(id);
                    if d1.is_live_fts_file(fid) && self.files.contains_key(&fid) {
                        out.push((fid, score));
                    }
                }
            }
            EngineBackend::Legacy(_) => {
                return self.legacy_file_content_bm25(fts_query, limit);
            }
        }
        out
    }

    /// Bounded literal scan restricted to a caller-supplied `scope_files` set (used when
    /// `file:<prefix>*` narrows a monorepo query whose sub-project lacks `file_content_fts` rows).
    fn search_literals_in_files(
        &self,
        literal: &str,
        scope_files: &HashSet<FileId>,
        include_tests: bool,
        path_hints: &[String],
        limit: usize,
    ) -> Vec<LiteralHit> {
        let needle = literal.trim();
        if needle.len() < 3 || scope_files.is_empty() {
            return Vec::new();
        }
            let mut hits = Vec::new();
            // Check `file_content_fts` first, then fall back to disk scan (prod first, then
            // generated files if an ALL_CAPS code lives in generated protocol enums).
            for allow_gen in [false, true] {
                if !hits.is_empty() {
                    break;
                }
                let mut files: Vec<(usize, &FileEntry)> = scope_files
                    .iter()
                    .filter_map(|fid| self.files.get(fid))
                    .filter(|f| {
                        (allow_gen || !f.is_generated)
                            && (!allow_gen || f.is_generated)
                            && (include_tests || !f.is_test)
                    })
                    .map(|f| {
                        let pl = f.path.to_ascii_lowercase();
                        let hint_hits =
                            path_hints.iter().filter(|h| pl.contains(h.as_str())).count();
                        (hint_hits, f)
                    })
                    .collect();
                files.sort_by(|(ha, a), (hb, b)| hb.cmp(ha).then_with(|| a.path.cmp(&b.path)));
                for (_, fe) in files.into_iter().take(650) {
                    if hits.len() >= limit {
                        break;
                    }
                    if let Some((ln, snippet, enclosing)) =
                        self.resolve_literal_in_file(fe.file_id, needle)
                    {
                        let nid = enclosing
                            .as_ref()
                            .map(|r| r.nid)
                            .or_else(|| self.file_node_id_for_file(fe.file_id));
                        hits.push(LiteralHit {
                            file_id: fe.file_id,
                            file_path: fe.path.clone(),
                            nid,
                            symbol_name: enclosing.map(|r| r.qualified_name),
                            line: ln,
                            snippet,
                        });
                    }
                }
            }
            hits
    }

    pub(crate) fn find_enclosing_node(&self, fid: FileId, line: u32) -> Option<NodeRecord> {
        if let EngineBackend::Legacy(leg) = &self.backend {
            let fe = self.files.get(&fid)?;
            if let Some(row) = leg.store.enclosing_node(&fe.path, line).ok().flatten() {
                let node = self.legacy_convert(row);
                let nid = node.rec.nid;
                let rec = node.rec.clone();
                Self::legacy_cache(leg).nodes.insert(nid, Some(node));
                return Some(rec);
            }
            // Doc-comment lookahead: when a literal match falls on a comment immediately
            // above a symbol declaration, attach it to that following symbol.
            for delta in 1..=4u32 {
                if let Some(row) = leg.store.enclosing_node(&fe.path, line + delta).ok().flatten() {
                    let node = self.legacy_convert(row);
                    if node.rec.kind != NodeKind::File {
                        let nid = node.rec.nid;
                        let rec = node.rec.clone();
                        Self::legacy_cache(leg).nodes.insert(nid, Some(node));
                        return Some(rec);
                    }
                }
            }
            return None;
        }
        let mut best: Option<NodeRecord> = None;
        let mut nearest_after: Option<NodeRecord> = None;
        for nid in self.nodes_in_file_fast(fid, 400) {
            let Some(rec) = self.get_node(nid) else {
                continue;
            };
            if rec.file_id != fid || rec.kind == NodeKind::File {
                continue;
            }
            if rec.start_line <= line && line <= rec.end_line {
                let span = rec.end_line.saturating_sub(rec.start_line);
                let replace = match &best {
                    None => true,
                    Some(prev) => span < prev.end_line.saturating_sub(prev.start_line),
                };
                if replace {
                    best = Some(rec);
                }
            } else if rec.start_line > line && rec.start_line <= line + 4 {
                let replace = match &nearest_after {
                    None => true,
                    Some(prev) => rec.start_line < prev.start_line,
                };
                if replace {
                    nearest_after = Some(rec);
                }
            }
        }
        best.or(nearest_after)
    }

    // ========================================================================
    // Full 14-Predicate Selector Algebra Evaluator
    // ========================================================================

    /// Evaluate a parsed [`SelectorExpr`] directly over Roaring bitmaps, CSR, FSTs, and SQLite.
    pub fn eval_selector(&self, expr: &SelectorExpr) -> Result<SelectorEvalResult> {
        let mut ctx = EvalCollector::default();
        let bm = self.eval_expr_bitmap(expr, &mut ctx)?;
        let node_ids: Vec<NodeId> = bm.iter().map(NodeId).collect();

        let mut file_set: BTreeSet<FileId> = ctx.extra_file_ids.into_iter().collect();
        for &nid in &node_ids {
            if let Some(rec) = self.get_node(nid) {
                file_set.insert(rec.file_id);
            }
        }

        Ok(SelectorEvalResult {
            node_ids,
            file_ids: file_set.into_iter().collect(),
            flows: ctx.flows,
            contracts: ctx.contracts,
            cycles: ctx.cycles,
            dead_code: ctx.dead_code,
            orphans: ctx.orphans,
            literal_hits: ctx.literal_hits,
            warnings: ctx.warnings,
        })
    }

    fn eval_expr_bitmap(
        &self,
        expr: &SelectorExpr,
        ctx: &mut EvalCollector,
    ) -> Result<RoaringBitmap> {
        match expr {
            SelectorExpr::Predicate(pred) => self.eval_predicate(pred, ctx),
            SelectorExpr::Not(inner) => {
                let inner_bm = self.eval_expr_bitmap(inner, ctx)?;
                let mut univ = self.universe_bitmap();
                univ -= &inner_bm;
                Ok(univ)
            }
            SelectorExpr::Traverse { expr, dir, depth } => {
                let seed_bm = self.eval_expr_bitmap(expr, ctx)?;
                Ok(self.traverse_bitmap(&seed_bm, *dir, *depth))
            }
            SelectorExpr::Flow { .. } => {
                let (legs, leg_hops) = expr
                    .flatten_flow_chain()
                    .expect("SelectorExpr::Flow always flattens");
                let mut leg_nodes: Vec<Vec<NodeId>> = Vec::with_capacity(legs.len());
                for leg in &legs {
                    let bm = self.eval_expr_bitmap(leg, ctx)?;
                    leg_nodes.push(bm.iter().map(NodeId).collect());
                }
                let (paths, flow_warnings) = self.trace_waypoint_chain(
                    &leg_nodes,
                    &leg_hops,
                    &FlowOptions::default(),
                    true,
                    &HashSet::new(),
                    |_| true,
                );
                let mut out = RoaringBitmap::new();
                for path in &paths {
                    for &nid in &path.nodes {
                        out.insert(nid.raw());
                    }
                }
                ctx.flows.extend(paths);
                ctx.warnings.extend(flow_warnings);
                Ok(out)
            }
            SelectorExpr::And { lhs, rhs, .. } => {
                let a = self.eval_expr_bitmap(lhs, ctx)?;
                let b = self.eval_expr_bitmap(rhs, ctx)?;
                Ok(a & b)
            }
            SelectorExpr::Diff { lhs, rhs } => {
                let mut a = self.eval_expr_bitmap(lhs, ctx)?;
                let b = self.eval_expr_bitmap(rhs, ctx)?;
                a -= &b;
                Ok(a)
            }
            SelectorExpr::Or { lhs, rhs } => {
                let a = self.eval_expr_bitmap(lhs, ctx)?;
                let b = self.eval_expr_bitmap(rhs, ctx)?;
                Ok(a | b)
            }
        }
    }

    fn eval_predicate(
        &self,
        pred: &Predicate,
        ctx: &mut EvalCollector,
    ) -> Result<RoaringBitmap> {
        let mut bm = RoaringBitmap::new();
        match pred {
            Predicate::Sym { name, .. } => {
                for nid in self.lookup_symbol_nodes(name) {
                    bm.insert(nid.raw());
                }
            }
            Predicate::Pkg(opt_name) => {
                let target_pkgs: Vec<PackageId> = match opt_name {
                    Some(pat) => {
                        let lower = pat.to_ascii_lowercase();
                        self.packages
                            .values()
                            .filter(|p| {
                                glob_match(&lower, &p.name.to_ascii_lowercase())
                                    || (!p.root_path.is_empty()
                                        && glob_match(&lower, &p.root_path.to_ascii_lowercase()))
                            })
                            .map(|p| p.pkg_id)
                            .collect()
                    }
                    None => vec![self.active_cwd_package()],
                };
                for pkg_id in target_pkgs {
                    bm |= self.bitmap_for_tag(BitmapTag::PackageId, pkg_id.raw());
                }
            }
            Predicate::Repo(opt_pat) => {
                let active_binding = self.active_call_repo.borrow();
                let active = active_binding.as_deref();
                let is_all = opt_pat
                    .as_deref()
                    .is_some_and(|p| p.trim() == "*" || p.trim().eq_ignore_ascii_case("all"));
                if is_all {
                    bm = self.universe_bitmap();
                } else {
                    let pkg_ids = self.package_ids_for_repo_pattern(opt_pat.as_deref(), active);
                    if !pkg_ids.is_empty() && matches!(self.backend, EngineBackend::D1(_)) {
                        for pkg_id in pkg_ids {
                            bm |= self.bitmap_for_tag(BitmapTag::PackageId, pkg_id.raw());
                        }
                    } else {
                        let fids = self.file_ids_for_repo_pattern(opt_pat.as_deref(), active);
                        for nid in self.node_ids_in_files(&fids) {
                            bm.insert(nid.raw());
                        }
                    }
                }
            }
            Predicate::File(pat) => {
                let matched_fids = self.match_files_by_pattern(pat);
                for &fid in &matched_fids {
                    ctx.extra_file_ids.push(fid);
                }
                let fset: HashSet<FileId> = matched_fids.into_iter().collect();
                for nid in self.node_ids_in_files(&fset) {
                    bm.insert(nid.raw());
                }
            }
            Predicate::Kind(kinds) => {
                for &k in kinds {
                    bm |= self.bitmap_for_tag(BitmapTag::NodeKind, u32::from(k as u8));
                }
            }
            Predicate::Diff(range) => {
                let changed = self.git_diff_files(range.as_deref());
                if changed.is_empty() {
                    ctx.warnings.push(
                        "warning[W201]: selector `diff:` matched 0 dirty files in working tree"
                            .to_string(),
                    );
                } else {
                    let fset: HashSet<FileId> = changed
                        .iter()
                        .filter_map(|p| self.file_path_to_id.get(p).copied())
                        .collect();
                    for &fid in &fset {
                        ctx.extra_file_ids.push(fid);
                    }
                    for nid in self.node_ids_in_files(&fset) {
                        bm.insert(nid.raw());
                    }
                }
            }
            Predicate::Dead(mode) => {
                let report = analyze_dead_code(self, *mode);
                for sym in &report.dead_symbols {
                    bm.insert(sym.nid.raw());
                }
                ctx.dead_code = Some(report);
            }
            Predicate::Orphans(mode) => {
                let report = find_unreachable_files(self, *mode);
                let orphan_fids: HashSet<FileId> =
                    report.orphans.iter().map(|o| o.file_id).collect();
                for &fid in &orphan_fids {
                    ctx.extra_file_ids.push(fid);
                }
                for nid in self.node_ids_in_files(&orphan_fids) {
                    bm.insert(nid.raw());
                }
                ctx.orphans = Some(report);
            }
            Predicate::Contract(tokens) => {
                let mut q = ContractQuery::default();
                for tok in tokens {
                    match tok {
                        ContractFilterToken::Kind(k) => q.types.push(*k),
                        ContractFilterToken::Status(s) => q.statuses.push(match s {
                            ContractStatusFilter::Matched => ContractStatus::Matched,
                            ContractStatusFilter::Orphan => ContractStatus::Orphan,
                            ContractStatusFilter::Drift => ContractStatus::Drift,
                            ContractStatusFilter::Undef => ContractStatus::Undef,
                        }),
                    }
                }
                let report = self.contracts(&q)?;
                let mut fset = HashSet::new();
                for g in &report.groups {
                    for ep in g
                        .producers
                        .iter()
                        .chain(&g.consumers)
                        .chain(&g.schemas)
                        .chain(&g.migrations)
                    {
                        fset.insert(ep.file_id);
                        if let Some(nid) = ep.nid {
                            bm.insert(nid.raw());
                        }
                    }
                }
                for &fid in &fset {
                    ctx.extra_file_ids.push(fid);
                }
                // Include file nodes for contract rows that didn't bind to a specific symbol `nid`.
                if bm.is_empty() && !fset.is_empty() {
                    for nid in self.node_ids_in_files(&fset) {
                        bm.insert(nid.raw());
                    }
                }
                ctx.contracts = Some(report);
            }
            Predicate::Test(opt_glob) => {
                bm = self.bitmap_for_tag(BitmapTag::IsTest, 0);
                if let Some(pat) = opt_glob {
                    let matched_fids: HashSet<FileId> =
                        self.match_files_by_pattern(pat).into_iter().collect();
                    let mut filtered = RoaringBitmap::new();
                    for raw in bm.iter() {
                        if let Some(rec) = self.get_node(NodeId(raw)) {
                            if matched_fids.contains(&rec.file_id) {
                                filtered.insert(raw);
                            }
                        }
                    }
                    bm = filtered;
                }
            }
            Predicate::Observed(source_filter) => {
                for obs in &self.observed_edges {
                    if observed_matches_filter(obs, *source_filter) {
                        bm.insert(obs.src_nid.raw());
                        bm.insert(obs.dst_nid.raw());
                        if obs.test_nid != 0 {
                            bm.insert(obs.test_nid);
                        }
                    }
                }
                // Also include CSR edges flagged EdgeFlags::OBSERVED (D1 only).
                if matches!(self.backend, EngineBackend::D1(_)) {
                    for nid in self.all_live_node_ids() {
                        for e in self.forward_neighbors(nid) {
                            if e.flags.contains(EdgeFlags::OBSERVED) {
                                bm.insert(nid.raw());
                                bm.insert(e.peer.raw());
                            }
                        }
                    }
                }
            }
            Predicate::Cycles => {
                let m = self.map(None)?;
                let mut cycle_fids = HashSet::new();
                for cyc in &m.cycles {
                    for &fid in &cyc.file_ids {
                        cycle_fids.insert(fid);
                        ctx.extra_file_ids.push(fid);
                    }
                }
                for nid in self.node_ids_in_files(&cycle_fids) {
                    bm.insert(nid.raw());
                }
                ctx.cycles = Some(m.cycles);
            }
            Predicate::Impl(type_name) => {
                let h = self.implementations(type_name)?;
                for sub in &h.subtypes {
                    bm.insert(sub.nid.raw());
                }
            }
            Predicate::Lit(text) => {
                let hits = self.search_literals(text, 64);
                let mut fids = HashSet::new();
                for hit in &hits {
                    fids.insert(hit.file_id);
                    ctx.extra_file_ids.push(hit.file_id);
                    if let Some(nid) = hit.nid {
                        bm.insert(nid.raw());
                    }
                }
                if bm.is_empty() && !fids.is_empty() {
                    for nid in self.node_ids_in_files(&fids) {
                        bm.insert(nid.raw());
                    }
                }
                ctx.literal_hits.extend(hits);
            }
            Predicate::Gen => {
                bm = self.bitmap_for_tag(BitmapTag::IsGenerated, 0);
            }
        }
        Ok(bm)
    }

    fn active_cwd_package(&self) -> PackageId {
        let borrowed_cwd = self.active_call_cwd.borrow();
        let Some(cwd) = borrowed_cwd.as_ref().or(self.cwd.as_ref()) else {
            return PackageId::ROOT;
        };
        let canon = cwd.canonicalize().unwrap_or_else(|_| cwd.clone());
        let Ok(rel) = canon.strip_prefix(&self.repo_root) else {
            return PackageId::ROOT;
        };
        let rel_posix = normalize_rel_path(&rel.to_string_lossy());
        let mut best: Option<(usize, PackageId)> = None;
        for pkg in self.packages.values() {
            if pkg.root_path.is_empty() {
                if best.is_none() {
                    best = Some((0, pkg.pkg_id));
                }
            } else if rel_posix == pkg.root_path
                || rel_posix.starts_with(&format!("{}/", pkg.root_path))
            {
                let len = pkg.root_path.len();
                if best.is_none_or(|(bl, _)| len > bl) {
                    best = Some((len, pkg.pkg_id));
                }
            }
        }
        best.map(|(_, id)| id).unwrap_or(PackageId::ROOT)
    }

    pub(crate) fn match_files_by_pattern(&self, pattern: &str) -> Vec<FileId> {
        let norm = normalize_rel_path(pattern);
        let lower = norm.to_ascii_lowercase();
        let mut out = BTreeSet::new();

        // Fast suffix lookup via FST_REV_PATHS on D1 when pattern has no globs.
        if !norm.contains('*') && !norm.contains('?') {
            if let EngineBackend::D1(d1) = &self.backend {
                for fid in d1.stacked.base().lookup_path_suffix(&norm) {
                    if self.files.contains_key(&fid) {
                        out.insert(fid);
                    }
                }
            }
        }

        if out.is_empty() {
            let anchored_root = pattern.starts_with('/') || pattern.starts_with("./");
            let seg_glob = if !anchored_root {
                Some(format!("*/{lower}"))
            } else {
                None
            };
            for fe in self.files.values() {
                let p_low = fe.path.to_ascii_lowercase();
                let base_low = p_low.rsplit('/').next().unwrap_or(&p_low);
                if glob_match(&lower, &p_low)
                    || glob_match(&lower, base_low)
                    || seg_glob.as_deref().is_some_and(|sg| glob_match(sg, &p_low))
                    || p_low.ends_with(&format!("/{lower}"))
                    || p_low == lower
                {
                    out.insert(fe.file_id);
                }
            }
        }
        out.into_iter().collect()
    }

    fn traverse_bitmap(
        &self,
        seeds: &RoaringBitmap,
        dir: TraversalDir,
        depth: u8,
    ) -> RoaringBitmap {
        let max_depth = depth.clamp(1, MAX_TRAVERSAL_DEPTH);
        let mut visited = RoaringBitmap::new();
        let mut frontier: VecDeque<(NodeId, u8)> = VecDeque::new();
        for raw in seeds.iter() {
            visited.insert(raw);
            frontier.push_back((NodeId(raw), 0));
        }

        while let Some((curr, dist)) = frontier.pop_front() {
            if dist >= max_depth {
                continue;
            }
            let mut next_peers = Vec::new();
            match dir {
                TraversalDir::Callers => {
                    for e in self.reverse_neighbors(curr) {
                        if e.kind != EdgeKind::Contains {
                            next_peers.push(e.peer);
                        }
                    }
                }
                TraversalDir::Callees => {
                    for e in self.forward_neighbors(curr) {
                        if e.kind != EdgeKind::Contains {
                            next_peers.push(e.peer);
                        }
                    }
                }
                TraversalDir::Both => {
                    for e in self.reverse_neighbors(curr) {
                        if e.kind != EdgeKind::Contains {
                            next_peers.push(e.peer);
                        }
                    }
                    for e in self.forward_neighbors(curr) {
                        if e.kind != EdgeKind::Contains {
                            next_peers.push(e.peer);
                        }
                    }
                }
            }
            for peer in next_peers {
                if visited.insert(peer.raw()) {
                    frontier.push_back((peer, dist + 1));
                }
            }
        }
        visited
    }

    // ========================================================================
    // Hybrid Ranking (`find` / `explore`)
    // ========================================================================

    /// Hybrid FST + SQLite FTS5 (`nodes_fts`, `object_members_fts`, `file_content_fts`)
    /// with PascalCase overload disambiguation, test-isolation penalty, Roaring bitmask
    /// filtering, automatic named-symbol flow, and bounded dynamic boundary slicing.
    pub fn find(&self, query: &str, opts: &FindOptions) -> Result<FindResult> {
        let start = Instant::now();
        let looks_structured_selector = query.contains("~>")
            || query.contains("file:")
            || query.contains("kind:")
            || query.contains("pkg:")
            || query.contains("repo:")
            || query.contains("lang:")
            || query.contains("contract:")
            || query.contains("calls(")
            || query.contains("called_by(")
            || query.contains("~test:")
            || query.contains("test:");
        let effective_query_owned = if !opts.strict_selector && !looks_structured_selector {
            crate::bm25f::strip_pr_issue_boilerplate(query)
        } else {
            query.to_string()
        };
        let effective_query = effective_query_owned.as_str();
        let prev_call_repo = self.active_call_repo.replace(opts.active_repo_prefix.clone());
        let prev_call_cwd = self.active_call_cwd.replace(opts.cwd.clone());
        struct CallCtxGuard<'a> {
            engine: &'a QueryEngine,
            prev_repo: Option<String>,
            prev_cwd: Option<PathBuf>,
        }
        impl Drop for CallCtxGuard<'_> {
            fn drop(&mut self) {
                self.engine.active_call_repo.replace(self.prev_repo.take());
                self.engine.active_call_cwd.replace(self.prev_cwd.take());
            }
        }
        let _call_ctx_guard = CallCtxGuard {
            engine: self,
            prev_repo: prev_call_repo,
            prev_cwd: prev_call_cwd,
        };

        let mut expr = if opts.strict_selector {
            parse_selector(query)?
        } else {
            parse_selector_lenient(effective_query)?
        };
        if let Some(ref rf) = opts.repo_filter {
            let trimmed = rf.trim();
            if !trimmed.is_empty() && trimmed != "*" && !trimmed.eq_ignore_ascii_case("all") {
                let repo_pred = SelectorExpr::Predicate(Predicate::Repo(Some(trimmed.to_string())));
                expr = SelectorExpr::And {
                    lhs: Box::new(repo_pred),
                    rhs: Box::new(expr),
                    implicit: false,
                };
            }
        }
        if !effective_query.trim_start().starts_with("file:")
            && let SelectorExpr::Predicate(Predicate::File(ref pat)) = expr
            && !pat.contains('/')
            && self.match_files_by_pattern(pat).is_empty()
        {
            expr = SelectorExpr::Predicate(Predicate::Sym {
                name: pat.clone(),
                bare: true,
            });
        }
        let include_tests = opts.include_tests || expr.mentions_positive_test();
        let include_gen = opts.include_generated || expr.mentions_positive_gen();

        if !opts.strict_selector
            && let Some(err) = crate::selector::lenient_syntax_warning(effective_query)
        {
            // Matches for the words of a broken selector look like its answer, so there are none.
            return Ok(FindResult {
                query: query.to_string(),
                matches: Vec::new(),
                literal_hits: Vec::new(),
                flows: Vec::new(),
                neighbors: Vec::new(),
                contracts: Vec::new(),
                affected_tests: Vec::new(),
                dynamic_boundaries: Vec::new(),
                missing_symbols: Vec::new(),
                omitted_flows: 0,
                omitted_matches: 0,
                omitted_neighbors: 0,
                warnings: vec![format!(
                    "{SYNTAX_WARNING_PREFIX}: no search ran, correct the selector and run it again\n{}",
                    err.format_rustc().trim_end()
                )],
                elapsed_us: start.elapsed().as_micros() as u64,
            });
        }
        let mut warnings = Vec::new();
        let flow_scope = if opts.include_flows {
            self.contract_flow_scope(query)
        } else {
            ContractFlowScope::default()
        };
        let mut literal_hits = Vec::new();
        let mut missing_symbols = Vec::new();
        let mut flows = Vec::new();
        let mut ranked: Vec<RankedMatch>;
        let mut eff_include_tests = include_tests;
        let mut eff_exclude_files: HashSet<FileId> = HashSet::new();
        let mut is_explicit_flow_query = false;
        let mut bag_evidence = BagEvidence::default();
        let mut is_bare_bag_query = false;

        if let Some(tokens) = expr.as_bare_symbol_bag() {
            is_bare_bag_query = true;
            ranked = self.rank_symbol_bag(
                effective_query,
                &tokens,
                include_tests,
                false,
                include_gen,
                None,
                None,
                None,
                None,
                &mut literal_hits,
                &mut missing_symbols,
                &mut bag_evidence,
            );
            if opts.include_flows {
                flows = self.compute_auto_flows(
                    &tokens,
                    &ranked,
                    None,
                    None,
                    None,
                    include_tests,
                    opts,
                    &flow_scope,
                );
            }
        } else if let Some((scope_expr, raw_tokens)) = expr.as_scoped_bag() {
            let tokens = crate::selector::filter_bag_stopwords(&raw_tokens);
            // Compound scope SQL pushdown: handle `file:<p>*`, `file:<p>* & ~test:`,
            // `~test: & file:<p>*`, `~test:`, `~test: & ~file:...`, and `(file:a | file:b) & ~test:`
            // directly without a slow full-monorepo universe bitmap scan.
            if let Some(plan) = self.try_plan_fast_scope(scope_expr) {
                if plan.force_exclude_tests {
                    eff_include_tests = false;
                }
                let eff_include_gen = if plan.force_exclude_gen {
                    false
                } else {
                    include_gen
                };
                eff_exclude_files = plan.exclude_files.clone();
                let exclude_opt = if eff_exclude_files.is_empty() {
                    None
                } else {
                    Some(&eff_exclude_files)
                };
                ranked = self.rank_symbol_bag(
                    effective_query,
                    &tokens,
                    eff_include_tests,
                    plan.force_exclude_tests,
                    eff_include_gen,
                    None,
                    plan.include_files.as_ref(),
                    exclude_opt,
                    plan.sql_prefix.as_deref(),
                    &mut literal_hits,
                    &mut missing_symbols,
                    &mut bag_evidence,
                );
                if let Some(ref inc) = plan.include_files {
                    literal_hits.retain(|h| inc.contains(&h.file_id));
                }
                if !eff_exclude_files.is_empty() {
                    literal_hits.retain(|h| !eff_exclude_files.contains(&h.file_id));
                }
                if plan.force_exclude_tests {
                    literal_hits.retain(|h| !self.files.get(&h.file_id).is_some_and(|f| f.is_test));
                }
                if opts.include_flows {
                    flows = self.compute_auto_flows(
                        &tokens,
                        &ranked,
                        None,
                        plan.include_files.as_ref(),
                        exclude_opt,
                        eff_include_tests,
                        opts,
                        &flow_scope,
                    );
                }
            } else {
                self.collect_excluded_files(scope_expr, &mut eff_exclude_files);
                if self.expr_negates_test(scope_expr) {
                    eff_include_tests = false;
                }
                let exclude_opt = if eff_exclude_files.is_empty() {
                    None
                } else {
                    Some(&eff_exclude_files)
                };
                let mut ctx = EvalCollector::default();
                let scope_bm = self.eval_expr_bitmap(scope_expr, &mut ctx)?;
                warnings.extend(ctx.warnings);
                ranked = self.rank_symbol_bag(
                    effective_query,
                    &tokens,
                    eff_include_tests,
                    false,
                    include_gen,
                    Some(&scope_bm),
                    None,
                    exclude_opt,
                    None,
                    &mut literal_hits,
                    &mut missing_symbols,
                    &mut bag_evidence,
                );
                literal_hits.retain(|h| h.nid.is_none_or(|n| scope_bm.contains(n.raw())));
                if opts.include_flows {
                    flows = self.compute_auto_flows(
                        &tokens,
                        &ranked,
                        Some(&scope_bm),
                        None,
                        exclude_opt,
                        eff_include_tests,
                        opts,
                        &flow_scope,
                    );
                }
            }
        } else if let Some((scope_opt, legs, leg_hops)) = expr.as_scoped_flow_chain() {
            is_explicit_flow_query = true;
            let mut scope_files: Option<HashSet<FileId>> = None;
            let mut scope_bm: Option<RoaringBitmap> = None;
            if let Some(scope_expr) = scope_opt {
                if let Some(plan) = self.try_plan_fast_scope(scope_expr) {
                    if plan.force_exclude_tests {
                        eff_include_tests = false;
                    }
                    eff_exclude_files = plan.exclude_files;
                    scope_files = plan.include_files;
                } else {
                    self.collect_excluded_files(scope_expr, &mut eff_exclude_files);
                    if self.expr_negates_test(scope_expr) {
                        eff_include_tests = false;
                    }
                    let mut sctx = EvalCollector::default();
                    scope_bm = Some(self.eval_expr_bitmap(scope_expr, &mut sctx)?);
                    warnings.extend(sctx.warnings);
                }
            }

            let mut fctx = EvalCollector::default();
            let mut leg_bitmaps: Vec<RoaringBitmap> = Vec::with_capacity(legs.len());
            for leg in &legs {
                leg_bitmaps.push(self.eval_expr_bitmap(leg, &mut fctx)?);
            }
            warnings.extend(fctx.warnings);

            let allowed_node = |nid: NodeId| -> bool {
                let Some(rec) = self.get_node(nid) else {
                    return false;
                };
                if eff_exclude_files.contains(&rec.file_id) {
                    return false;
                }
                if !eff_include_tests
                    && ((rec.flags & NODE_FLAG_TEST) != 0
                        || self.files.get(&rec.file_id).is_some_and(|f| f.is_test)
                        || is_inline_test_symbol(&rec.qualified_name))
                {
                    return false;
                }
                if !include_gen
                    && ((rec.flags & NODE_FLAG_GENERATED) != 0
                        || self
                            .files
                            .get(&rec.file_id)
                            .is_some_and(|f| f.is_generated))
                {
                    return false;
                }
                true
            };

            let rank_endpoint = |nid: NodeId| -> (u8, u8, u8, String, u32, String, u8) {
                let Some(rec) = self.get_node(nid) else {
                    return (3, 1, 1, String::new(), u32::MAX, String::new(), u8::MAX);
                };
                let kind_rank = if is_definition_kind(rec.kind) {
                    0u8
                } else if matches!(
                    rec.kind,
                    NodeKind::Import | NodeKind::Export | NodeKind::Parameter | NodeKind::File
                ) {
                    2u8
                } else {
                    1u8
                };
                let fp = self.files.get(&rec.file_id).map_or("", |f| f.path.as_str());
                let non_core = u8::from(path_is_non_core(fp));
                let is_test = u8::from(
                    (rec.flags & NODE_FLAG_TEST) != 0
                        || self.files.get(&rec.file_id).is_some_and(|f| f.is_test),
                );
                (
                    kind_rank,
                    non_core,
                    is_test,
                    fp.to_owned(),
                    rec.start_line,
                    rec.qualified_name,
                    rec.kind as u8,
                )
            };

            let mut leg_nodes: Vec<Vec<NodeId>> = Vec::with_capacity(leg_bitmaps.len());
            for (leg_idx, bm) in leg_bitmaps.into_iter().enumerate() {
                let mut nodes: Vec<NodeId> = bm
                    .iter()
                    .map(NodeId)
                    .filter(|&n| allowed_node(n))
                    .collect();
                // Apply positive scope to leg 0 (`srcs`) when it retains at least one candidate,
                // without clipping cross-tier downstream waypoints/targets across directories.
                if leg_idx == 0 {
                    if let Some(ref sf) = scope_files {
                        let scoped: Vec<NodeId> = nodes
                            .iter()
                            .copied()
                            .filter(|&n| self.get_node(n).is_some_and(|r| sf.contains(&r.file_id)))
                            .collect();
                        if !scoped.is_empty() {
                            nodes = scoped;
                        }
                    } else if let Some(ref sbm) = scope_bm {
                        let scoped: Vec<NodeId> = nodes
                            .iter()
                            .copied()
                            .filter(|&n| sbm.contains(n.raw()))
                            .collect();
                        if !scoped.is_empty() {
                            nodes = scoped;
                        }
                    }
                }
                nodes.sort_by_key(|&n| rank_endpoint(n));
                nodes.truncate(24);
                leg_nodes.push(nodes);
            }

            let base_flow_opts = FlowOptions {
                max_hops: 8,
                max_paths: 5,
                max_unnamed_bridges: None,
                include_observed: true,
                include_cross_tier: true,
                slice_budget: opts.slice_budget,
            };
            let (stitched_paths, chain_warnings) = self.trace_waypoint_chain(
                &leg_nodes,
                &leg_hops,
                &base_flow_opts,
                eff_include_tests,
                &eff_exclude_files,
                allowed_node,
            );
            flows.extend(stitched_paths);
            warnings.extend(chain_warnings);
            for leg in &legs {
                self.collect_missing_symbols(leg, &mut missing_symbols);
            }
            if flows.is_empty() {
                if missing_symbols.is_empty() {
                    let hops: Vec<String> = leg_hops
                        .iter()
                        .map(|h| h.unwrap_or(base_flow_opts.max_hops).to_string())
                        .collect();
                    warnings.push(format!(
                        "{NO_PATH_PREFIX} for `{}` within {} hop(s)",
                        query.trim(),
                        hops.join(" + ")
                    ));
                } else {
                    warnings.retain(|w| w != EMPTY_FLOW_SET);
                    warnings.push(format!(
                        "{NO_PATH_PREFIX} for `{}`: not in the index: {}",
                        query.trim(),
                        missing_symbols.join(", ")
                    ));
                }
            }

            // Populate `ranked` with flow spine nodes (endpoints & waypoints first) so Tier 1 `SRC:`
            // always returns the source, waypoint, and target bodies in one call.
            let mut seen_rank: HashSet<NodeId> = HashSet::new();
            let mut scored: Vec<RankedMatch> = Vec::new();
            let mut push_ranked = |nid: NodeId, score: i32, reason: &str| {
                if seen_rank.insert(nid)
                    && let Some(detail) = self.get_node_detail(nid)
                {
                    if !include_gen && detail.is_generated {
                        return;
                    }
                    scored.push(RankedMatch {
                        detail,
                        score,
                        match_reasons: vec![reason.to_string()],
                        matched_lines: Vec::new(),
                    });
                }
            };
            let waypoint_set: HashSet<NodeId> = leg_nodes
                .iter()
                .skip(1)
                .take(leg_nodes.len().saturating_sub(2))
                .flatten()
                .copied()
                .collect();
            for path in &flows {
                let len = path.nodes.len();
                for (idx, &nid) in path.nodes.iter().enumerate() {
                    let is_end = idx == 0 || idx + 1 == len;
                    let score = if idx == 0 {
                        220
                    } else if is_end {
                        210
                    } else if waypoint_set.contains(&nid) {
                        205
                    } else {
                        160
                    };
                    push_ranked(nid, score, "flow");
                }
            }
            if let Some(srcs) = leg_nodes.first() {
                for &nid in srcs.iter().take(4) {
                    push_ranked(nid, 150, "flow-source");
                }
            }
            for wp in leg_nodes.iter().skip(1).take(leg_nodes.len().saturating_sub(2)) {
                for &nid in wp.iter().take(3) {
                    push_ranked(nid, 148, "flow-waypoint");
                }
            }
            if let Some(dsts) = leg_nodes.last() {
                for &nid in dsts.iter().take(4) {
                    push_ranked(nid, 145, "flow-target");
                }
            }
            ranked = scored;
        } else {
            // Structured Selector Algebra query (predicates, operators, flows, negations).
            let eval = self.eval_selector(&expr)?;
            warnings.extend(eval.warnings);
            let mut lit_lines_by_nid: HashMap<NodeId, Vec<u32>> = HashMap::new();
            for hit in &eval.literal_hits {
                if let Some(nid) = hit.nid
                    && hit.line > 0
                {
                    let entry = lit_lines_by_nid.entry(nid).or_default();
                    if !entry.contains(&hit.line) {
                        entry.push(hit.line);
                    }
                }
            }
            literal_hits.extend(eval.literal_hits);
            flows.extend(eval.flows);
            self.collect_missing_symbols(&expr, &mut missing_symbols);
            if flows.is_empty() && expr.mentions_flow() {
                warnings.push(format!("{NO_PATH_PREFIX} for `{}`", query.trim()));
            }

            let mut scored = Vec::new();
            for nid in eval.node_ids {
                let Some(detail) = self.get_node_detail(nid) else {
                    continue;
                };
                if !include_gen && detail.is_generated {
                    continue;
                }
                let mut score = 100i32;
                let mut reasons = vec!["selector".to_string()];
                if !include_tests && detail.is_test {
                    score -= 80;
                    reasons.push("test-penalty".to_string());
                }
                if detail.is_exported {
                    score += 10;
                }
                let matched_lines = lit_lines_by_nid.remove(&nid).unwrap_or_default();
                if !matched_lines.is_empty() {
                    reasons.push("literal-enclosing".to_string());
                    if detail.kind != NodeKind::File {
                        score += 35;
                    }
                } else if detail.kind == NodeKind::File {
                    score -= 15;
                }
                scored.push(RankedMatch {
                    detail,
                    score,
                    match_reasons: reasons,
                    matched_lines,
                });
            }
            // Gentle 1.30x caller-location boost when querying all repos inside a nested child repo
            // so caller's repo wins ties and rises to the top without hiding siblings.
            if opts.repo_filter.is_none()
                && let Some(ref active_pfx) = opts.active_repo_prefix
                && !active_pfx.is_empty()
            {
                let pfx_slash = format!("{}/", active_pfx.trim_matches('/'));
                for m in &mut scored {
                    if m.detail.file_path.starts_with(&pfx_slash) {
                        m.score = ((m.score as f64) * 1.30).round().clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32;
                    }
                }
            }
            scored.sort_by(|a, b| {
                b.score
                    .cmp(&a.score)
                    .then_with(|| a.detail.file_path.cmp(&b.detail.file_path))
                    .then_with(|| a.detail.start_line.cmp(&b.detail.start_line))
                    .then_with(|| a.detail.qualified_name.cmp(&b.detail.qualified_name))
            });
            ranked = scored;
        }

        // Apply caller-location 1.30x boost on bare-bag results too when querying all repos.
        if is_bare_bag_query
            && opts.repo_filter.is_none()
            && let Some(ref active_pfx) = opts.active_repo_prefix
            && !active_pfx.is_empty()
        {
            let pfx_slash = format!("{}/", active_pfx.trim_matches('/'));
            for m in &mut ranked {
                if m.detail.file_path.starts_with(&pfx_slash) {
                    m.score = ((m.score as f64) * 1.30).round().clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32;
                }
            }
            ranked.sort_by(|a, b| {
                b.score
                    .cmp(&a.score)
                    .then_with(|| a.detail.file_path.cmp(&b.detail.file_path))
                    .then_with(|| a.detail.start_line.cmp(&b.detail.start_line))
                    .then_with(|| a.detail.qualified_name.cmp(&b.detail.qualified_name))
            });
        }

        let mut omitted_matches = 0usize;
        if opts.limit > 0 && ranked.len() > opts.limit {
            let total_ranked = ranked.len();
            let cut = total_ranked - opts.limit;
            ranked.truncate(opts.limit);
            if expr.as_bare_symbol_bag().is_none() {
                omitted_matches = cut;
                warnings.push(format!(
                    "{cut} match(es) omitted by limit={}; pass --limit 0 (or limit: 0 in MCP) or run `pano blast` for all {total_ranked}",
                    opts.limit
                ));
            }
        }
        for m in &mut ranked {
            self.load_texts(&mut m.detail);
        }
        // A lowercase single word is not identifier-shaped, so `rank_symbol_bag` skips it.
        if let Some([only]) = expr.as_bare_symbol_bag().as_deref()
            && ranked.is_empty()
            && literal_hits.is_empty()
            && missing_symbols.is_empty()
        {
            missing_symbols.push((*only).to_string());
        }
        // Parts of the name matched other symbols. The answer must not look like a hit.
        if let Some([only]) = expr.as_bare_symbol_bag().as_deref()
            && missing_symbols.is_empty()
            && is_plain_identifier(only)
            && !self.is_part_of_a_name(only)
        {
            let live_lit_hits: Vec<LiteralHit> = self
                .search_literals(only, 8)
                .into_iter()
                .filter(|h| {
                    (eff_include_tests || !self.files.get(&h.file_id).is_some_and(|f| f.is_test))
                        && h.snippet.contains(only)
                })
                .collect();
            if live_lit_hits.is_empty() {
                missing_symbols.push((*only).to_string());
                ranked.clear();
                literal_hits.clear();
                flows.clear();
            } else {
                let hit_files: HashSet<FileId> = live_lit_hits.iter().map(|h| h.file_id).collect();
                ranked.retain(|m| {
                    hit_files.contains(&m.detail.file_id)
                        && live_lit_hits.iter().any(|h| {
                            h.file_id == m.detail.file_id
                                && h.line >= m.detail.start_line
                                && h.line <= m.detail.end_line
                        })
                });
                let kept_nids: HashSet<NodeId> = ranked.iter().map(|m| m.detail.nid).collect();
                flows.retain(|fp| fp.nodes.iter().any(|n| kept_nids.contains(n)));
                if !eff_include_tests {
                    literal_hits.retain(|h| !self.files.get(&h.file_id).is_some_and(|f| f.is_test));
                }
            }
        }
        if let Some([only]) = expr.as_bare_symbol_bag().as_deref()
            && missing_symbols.iter().any(|m| m.eq_ignore_ascii_case(only))
        {
            ranked.clear();
            flows.clear();
        }

        // Minimum-evidence abstention gate (`K3`): wordlist-free corpus-coverage gate on bare
        // non-selector queries. Abstains when no compound code identifier/path matched and either
        // zero content words exist in the repository OR a multi-word NL capability query (>= 5
        // content words) has >= 4 absent words and <= 35% vocabulary overlap.
        if is_bare_bag_query
            && !bag_evidence.has_compound_code_match
            && flow_scope.groups.is_empty()
        {
            let unmatched = bag_evidence
                .total_words
                .saturating_sub(bag_evidence.matched_words);
            let ratio = if bag_evidence.total_words > 0 {
                (bag_evidence.matched_words as f64) / (bag_evidence.total_words as f64)
            } else {
                1.0
            };
            let has_quoted_literal = query.contains('"') || query.contains('\'');
            let zero_overlap = literal_hits.is_empty()
                && bag_evidence.total_words > 0
                && bag_evidence.matched_words == 0;
            let low_nl_overlap = !has_quoted_literal
                && bag_evidence.total_words >= 5
                && unmatched >= 4
                && ratio <= 0.35;
            if zero_overlap || low_nl_overlap {
                ranked.clear();
                literal_hits.clear();
                flows.clear();
                warnings.push(format!(
                    "No confident matches in index for \"{}\" (0 compound symbols; lexical coverage {}/{} below threshold).",
                    query.trim(),
                    bag_evidence.matched_words,
                    bag_evidence.total_words
                ));
            }
        }

        let top_nids: Vec<NodeId> = ranked.iter().take(10).map(|m| m.detail.nid).collect();
        let wants_non_core_nb = query
            .split_whitespace()
            .any(is_non_core_query_token);
        let (neighbors, affected_tests, contracts, omitted_neighbors) = if opts.include_blast && !top_nids.is_empty() {
            let blast = self.blast_without_signatures(&top_nids, 1);
            let seed_dirs: HashSet<String> = ranked
                .iter()
                .take(6)
                .map(|m| {
                    m.detail
                        .file_path
                        .rsplit_once('/')
                        .map_or_else(String::new, |(d, _)| d.to_string())
                })
                .collect();
            let keep_nb = |item: &ImpactedSymbol| -> bool {
                // A match that calls another match is in the answer already.
                if top_nids.contains(&item.nid) {
                    return false;
                }
                if matches!(
                    item.kind,
                    NodeKind::File | NodeKind::Import | NodeKind::Export | NodeKind::Parameter
                ) {
                    return false;
                }
                if !eff_exclude_files.is_empty()
                    && self
                        .get_node(item.nid)
                        .is_some_and(|r| eff_exclude_files.contains(&r.file_id))
                {
                    return false;
                }
                if !wants_non_core_nb && path_is_non_core(&item.file_path) {
                    return false;
                }
                if !eff_include_tests
                    && (path_looks_like_test(&item.file_path)
                        || is_inline_test_symbol(&item.qualified_name))
                {
                    return false;
                }
                true
            };
            // Callees first (collaborating implementation), then production callers — never
            // drowned by tutorial/example/file callers.
            let mut nb: Vec<(u8, ImpactedSymbol)> = Vec::new();
            let mut seen_nb: HashSet<NodeId> = HashSet::new();
            for item in blast.callees {
                if keep_nb(&item) && seen_nb.insert(item.nid) {
                    nb.push((0, item));
                }
            }
            for item in blast.direct_callers {
                if keep_nb(&item) && seen_nb.insert(item.nid) {
                    nb.push((1, item));
                }
            }
            nb.sort_by(|(ca, a), (cb, b)| {
                let a_dir = a
                    .file_path
                    .rsplit_once('/')
                    .map_or("", |(d, _)| d);
                let b_dir = b
                    .file_path
                    .rsplit_once('/')
                    .map_or("", |(d, _)| d);
                let a_same = u8::from(!seed_dirs.contains(a_dir));
                let b_same = u8::from(!seed_dirs.contains(b_dir));
                let a_def = u8::from(!is_definition_kind(a.kind));
                let b_def = u8::from(!is_definition_kind(b.kind));
                ca.cmp(cb)
                    .then_with(|| a_same.cmp(&b_same))
                    .then_with(|| a_def.cmp(&b_def))
                    .then_with(|| a.file_path.cmp(&b.file_path))
                    .then_with(|| a.start_line.cmp(&b.start_line))
            });
            let mut omitted_neighbors_local = 0usize;
            let mut nb: Vec<ImpactedSymbol> = if opts.limit == 0 {
                nb.into_iter().map(|(_, x)| x).collect()
            } else {
                let total_nb = nb.len();
                if total_nb > 40 {
                    omitted_neighbors_local = total_nb - 40;
                    warnings.push(format!(
                        "{omitted_neighbors_local} neighbor(s) omitted (cap=40); pass --limit 0 or run `pano blast` for all {total_nb}"
                    ));
                }
                nb.into_iter().take(40).map(|(_, x)| x).collect()
            };
            self.load_signatures(&mut nb);
            let mut file_set = HashSet::new();
            for m in &ranked {
                file_set.insert(m.detail.file_id);
            }
            let mut c_report = self
                .contracts(&ContractQuery {
                    file_ids: Some(file_set),
                    ..ContractQuery::default()
                })
                .ok()
                .map(|r| r.groups)
                .unwrap_or_default();
            if flow_scope.key_only {
                c_report.clear();
            }
            for group in &flow_scope.groups {
                if !c_report.iter().any(|g| same_contract(g, group)) {
                    c_report.push((*group).clone());
                }
            }
            if let Some(patterns) = expr.file_scope() {
                let in_scope: HashSet<FileId> =
                    patterns.iter().flat_map(|p| self.match_files_by_pattern(p)).collect();
                c_report.retain_mut(|g| {
                    // A row prints the first endpoint of a side, and that must be one in scope.
                    let mut has_any = false;
                    for side in [&mut g.producers, &mut g.consumers, &mut g.schemas, &mut g.migrations] {
                        side.sort_by_key(|end| !in_scope.contains(&end.file_id));
                        has_any |= side.first().is_some_and(|end| in_scope.contains(&end.file_id));
                    }
                    has_any
                });
            }
            (nb, blast.affected_tests, c_report, omitted_neighbors_local)
        } else {
            (Vec::new(), Vec::new(), Vec::new(), 0)
        };

        let mut contracts = contracts;
        let mut omitted_flows = 0usize;
        if opts.include_flows && !is_explicit_flow_query && !contracts.is_empty() {
            omitted_flows = self.fold_contract_flows(
                &contracts,
                &ranked,
                &eff_exclude_files,
                eff_include_tests,
                opts.max_chars,
                &flow_scope,
                &mut flows,
                &mut warnings,
            );
        }
        // Keep JSON `result.contracts` consistent with text `CONTRACTS:` by dropping unrelated
        // bystander routes from the same file on focused symbol queries.
        if !contracts.is_empty()
            && !ranked.is_empty()
            && !ranked.iter().any(|m| m.detail.kind == NodeKind::File)
            && !flow_scope.key_only
            && !is_contract_shaped(query)
            && !query.contains("file:")
            && !query.contains("kind:route")
            && !query.contains("contracts:")
            && !query.contains("undef")
        {
            contracts.retain(|c| contract_relevance(c, query, &flows, &ranked) <= 1);
        }
        if flow_scope.key_only && !is_explicit_flow_query {
            flows.retain(|path| {
                path.nodes.iter().any(|n| flow_scope.endpoints.contains(n))
                    && path
                        .hops
                        .iter()
                        .all(|hop| !hop.cross_tier || flow_scope.names(hop.from_nid, hop.to_nid))
            });
        }

        let mut seen_sequences: HashSet<Vec<NodeId>> = HashSet::new();
        flows.retain(|path| seen_sequences.insert(path.nodes.clone()));

        let mut boundary_seeds = top_nids;
        for path in &flows {
            if let Some(&last) = path.nodes.last() {
                if !boundary_seeds.contains(&last) {
                    boundary_seeds.push(last);
                }
            }
        }
        let dynamic_boundaries = self.demand_slice_boundaries(&boundary_seeds, opts.slice_budget);

        Ok(FindResult {
            query: query.to_string(),
            matches: ranked,
            literal_hits,
            flows,
            neighbors,
            contracts,
            affected_tests,
            dynamic_boundaries,
            missing_symbols,
            omitted_flows,
            omitted_matches,
            omitted_neighbors,
            warnings,
            elapsed_us: start.elapsed().as_micros() as u64,
        })
    }

    /// True when a blast target names nothing in the index: no symbol, file, route or table.
    ///
    /// An empty result alone is no proof. `diff:` on a clean tree and `create_order & test:` name
    /// known things, and a contract without consumers is a contract.
    #[must_use]
    pub fn is_blast_target_missing(&self, target: &str, blast: &BlastResult) -> bool {
        if !blast.seeds.is_empty()
            || !blast.contract_consumers.is_empty()
            || !blast.direct_callers.is_empty()
            || !self.contract_target_groups(target).is_empty()
        {
            return false;
        }
        // A route or key that no contract has. Its words can still match unrelated symbols.
        if is_contract_shaped(target) {
            return true;
        }
        let Ok(expr) = parse_selector(target) else {
            return true;
        };
        if let Some([only]) = expr.as_bare_symbol_bag().as_deref()
            && !only.contains('*')
            && !only.contains('?')
            && self.file_by_path(target.trim()).is_none()
        {
            return true;
        }
        let mut requested = Vec::new();
        expr.requested_symbols(&mut requested);
        if requested.is_empty() {
            return !expr.mentions_state();
        }
        let mut missing = Vec::new();
        self.collect_missing_symbols(&expr, &mut missing);
        !missing.is_empty()
    }

    /// Append the symbols `expr` asks for that match nothing in the index.
    pub fn collect_missing_symbols(&self, expr: &SelectorExpr, out: &mut Vec<String>) {
        let mut names = Vec::new();
        expr.requested_symbols(&mut names);
        for name in names {
            let has_real_def = self.lookup_symbol_nodes(name).into_iter().any(|nid| {
                self.get_node(nid).is_some_and(|r| {
                    !matches!(r.kind, NodeKind::File | NodeKind::Import | NodeKind::Export)
                })
            });
            if !out.iter().any(|m| m == name) && !has_real_def {
                out.push(name.to_string());
            }
        }
    }

    /// Plan a fast file/flag scope pushdown for conjunctive scope expressions without
    /// evaluating a full-repo universe bitmap (`file:<p>*`, `file:<p>* & ~test:`, `~test:`,
    /// `~test: & ~file:...`, `(file:a | file:b) & ~test:`). Returns `None` for complex scopes.
    fn try_plan_fast_scope(&self, expr: &SelectorExpr) -> Option<FastScopePlan> {
        let mut plan = FastScopePlan::default();
        if !self.collect_fast_scope(expr, &mut plan) {
            return None;
        }
        // Only keep `sql_prefix` when EVERY matched file actually starts with that prefix
        // (so suffix-matched `file:scraper/social/*` is never dropped by a root-anchored LIKE).
        if let (Some(prefix), Some(inc)) = (&plan.sql_prefix, &plan.include_files) {
            let p_low = prefix.to_ascii_lowercase();
            let all_prefixed = !inc.is_empty()
                && inc.iter().all(|fid| {
                    self.files
                        .get(fid)
                        .is_some_and(|f| f.path.to_ascii_lowercase().starts_with(&p_low))
                });
            if !all_prefixed {
                plan.sql_prefix = None;
            }
        }
        Some(plan)
    }

    fn collect_fast_scope(&self, expr: &SelectorExpr, plan: &mut FastScopePlan) -> bool {
        match expr {
            SelectorExpr::And { lhs, rhs, .. } => {
                self.collect_fast_scope(lhs, plan) && self.collect_fast_scope(rhs, plan)
            }
            SelectorExpr::Predicate(Predicate::File(pat)) => {
                let matched: HashSet<FileId> =
                    self.match_files_by_pattern(pat).into_iter().collect();
                let clean_prefix = pat
                    .trim_start_matches("./")
                    .trim_start_matches('/')
                    .trim_end_matches('*')
                    .to_string();
                if plan.include_files.is_none()
                    && !clean_prefix.is_empty()
                    && !clean_prefix.contains('*')
                    && !clean_prefix.contains('?')
                {
                    plan.sql_prefix = Some(clean_prefix);
                } else {
                    plan.sql_prefix = None;
                }
                match &mut plan.include_files {
                    Some(existing) => existing.retain(|fid| matched.contains(fid)),
                    None => plan.include_files = Some(matched),
                }
                true
            }
            SelectorExpr::Or { .. } => {
                let mut union_fids = HashSet::new();
                if !self.collect_file_union(expr, &mut union_fids) {
                    return false;
                }
                plan.sql_prefix = None;
                match &mut plan.include_files {
                    Some(existing) => existing.retain(|fid| union_fids.contains(fid)),
                    None => plan.include_files = Some(union_fids),
                }
                true
            }
            SelectorExpr::Not(inner) => match inner.as_ref() {
                SelectorExpr::Predicate(Predicate::Test(None)) => {
                    plan.force_exclude_tests = true;
                    true
                }
                SelectorExpr::Predicate(Predicate::Gen) => {
                    plan.force_exclude_gen = true;
                    true
                }
                SelectorExpr::Predicate(Predicate::File(pat)) => {
                    for fid in self.match_files_by_pattern(pat) {
                        plan.exclude_files.insert(fid);
                    }
                    true
                }
                _ => false,
            },
            _ => false,
        }
    }

    fn collect_file_union(&self, expr: &SelectorExpr, out: &mut HashSet<FileId>) -> bool {
        match expr {
            SelectorExpr::Predicate(Predicate::File(pat)) => {
                for fid in self.match_files_by_pattern(pat) {
                    out.insert(fid);
                }
                true
            }
            SelectorExpr::Or { lhs, rhs } => {
                self.collect_file_union(lhs, out) && self.collect_file_union(rhs, out)
            }
            _ => false,
        }
    }

    fn collect_excluded_files(&self, expr: &SelectorExpr, out: &mut HashSet<FileId>) {
        match expr {
            SelectorExpr::And { lhs, rhs, .. } => {
                self.collect_excluded_files(lhs, out);
                self.collect_excluded_files(rhs, out);
            }
            SelectorExpr::Not(inner) => {
                if let SelectorExpr::Predicate(Predicate::File(pat)) = inner.as_ref() {
                    for fid in self.match_files_by_pattern(pat) {
                        out.insert(fid);
                    }
                }
            }
            _ => {}
        }
    }

    fn expr_negates_test(&self, expr: &SelectorExpr) -> bool {
        match expr {
            SelectorExpr::And { lhs, rhs, .. } => {
                self.expr_negates_test(lhs) || self.expr_negates_test(rhs)
            }
            SelectorExpr::Not(inner) => {
                matches!(inner.as_ref(), SelectorExpr::Predicate(Predicate::Test(None)))
            }
            _ => false,
        }
    }

    pub(crate) fn resolve_contract_endpoint_node(&self, ep: &ContractEndpoint) -> Option<NodeRecord> {
        if let Some(nid) = ep.nid
            && let Some(rec) = self.get_node(nid)
        {
            return Some(rec);
        }
        if let Some(rec) = self.find_enclosing_node(ep.file_id, ep.line) {
            return Some(rec);
        }
        self.nodes_in_file_fast(ep.file_id, 16)
            .into_iter()
            .filter_map(|nid| self.get_node(nid))
            .find(|rec| rec.kind == NodeKind::File)
    }

    fn endpoint_allowed(
        &self,
        rec: &NodeRecord,
        include_tests: bool,
        exclude_files: &HashSet<FileId>,
    ) -> bool {
        if exclude_files.contains(&rec.file_id) {
            return false;
        }
        if !include_tests
            && ((rec.flags & NODE_FLAG_TEST) != 0
                || self.files.get(&rec.file_id).is_some_and(|f| f.is_test)
                || is_inline_test_symbol(&rec.qualified_name))
        {
            return false;
        }
        true
    }

    /// The contracts that `query` names by route or key, see [`ContractFlowScope`].
    fn contract_flow_scope(&self, query: &str) -> ContractFlowScope<'_> {
        let mut groups: Vec<&ContractGroup> = Vec::new();
        let mut key_only = false;
        if is_contract_shaped(query) {
            groups = self.contract_groups_named(query);
            key_only = !groups.is_empty();
        }
        if !key_only {
            let words: Vec<&str> = query
                .split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '&' | '|' | ','))
                .filter(|w| !w.is_empty())
                .collect();
            for (i, word) in words.iter().enumerate().filter(|(_, w)| is_contract_shaped(w)) {
                let with_verb = i
                    .checked_sub(1)
                    .map(|before| format!("{} {word}", words[before]))
                    .filter(|route| split_http_method_and_path(route).is_some());
                for group in self.contract_groups_named(with_verb.as_deref().unwrap_or(word)) {
                    if !groups.iter().any(|g| same_contract(g, group)) {
                        groups.push(group);
                    }
                }
            }
        }
        let endpoints = groups
            .iter()
            .flat_map(|g| g.producers.iter().chain(&g.consumers).chain(&g.schemas))
            .filter_map(|ep| self.resolve_contract_endpoint_node(ep))
            .map(|rec| rec.nid)
            .collect();
        ContractFlowScope {
            groups,
            endpoints,
            key_only,
        }
    }

    /// The matched symbols and their direct neighbors inside one tier.
    fn contract_flow_anchors(&self, ranked: &[RankedMatch]) -> HashSet<NodeId> {
        let mut near = HashSet::new();
        for m in ranked.iter().take(FLOW_ANCHOR_MATCHES) {
            near.insert(m.detail.nid);
            // A file reaches every symbol that it imports or runs.
            if m.detail.kind == NodeKind::File {
                continue;
            }
            for edge in self
                .forward_neighbors(m.detail.nid)
                .into_iter()
                .chain(self.reverse_neighbors(m.detail.nid))
            {
                if edge.kind != EdgeKind::Contains && !edge.flags.contains(EdgeFlags::CROSS_TIER) {
                    near.insert(edge.peer);
                }
            }
        }
        near
    }

    /// Fold `Matched` and `Drift` cross-language [`ContractGroup`]s (`HTTP`, `gRPC`,
    /// `GraphQL`, `WS`, `Topic`, `Temporal`, `Table`) directly into `flows` when not already
    /// represented by a CSR `CROSS_TIER` edge.
    #[allow(clippy::too_many_arguments)]
    fn fold_contract_flows(
        &self,
        contracts: &[ContractGroup],
        ranked: &[RankedMatch],
        exclude_files: &HashSet<FileId>,
        include_tests: bool,
        max_chars: usize,
        flow_scope: &ContractFlowScope<'_>,
        flows: &mut Vec<FlowPath>,
        warnings: &mut Vec<String>,
    ) -> usize {
        let near = self.contract_flow_anchors(ranked);
        let mut seen_pairs: HashSet<(NodeId, NodeId)> = HashSet::new();
        let mut seen_file_labels: HashSet<(String, String, String)> = HashSet::new();
        for fp in flows.iter() {
            for hop in &fp.hops {
                seen_pairs.insert((hop.from_nid, hop.to_nid));
                if let Some(ref lbl) = hop.dynamic_label {
                    seen_file_labels.insert((
                        hop.from_file.clone(),
                        hop.to_file.clone(),
                        lbl.clone(),
                    ));
                }
            }
        }

        let ranked_nids: HashSet<NodeId> = ranked.iter().take(12).map(|m| m.detail.nid).collect();

        struct FoldCand {
            priority: u8,
            cross_file: bool,
            src_rec: NodeRecord,
            dst_rec: NodeRecord,
            callsite_line: u32,
            label: String,
            registered_at: Option<String>,
        }

        let mut cands: Vec<FoldCand> = Vec::new();
        for group in contracts {
            if !matches!(group.status, ContractStatus::Matched | ContractStatus::Drift) {
                continue;
            }
            if !matches!(
                group.contract_type,
                ContractKind::Http
                    | ContractKind::Grpc
                    | ContractKind::GraphQl
                    | ContractKind::Ws
                    | ContractKind::Topic
                    | ContractKind::Temporal
                    | ContractKind::Table
            ) {
                continue;
            }

            let (from_eps, to_eps): (&[ContractEndpoint], &[ContractEndpoint]) =
                match group.contract_type {
                    ContractKind::Http
                    | ContractKind::Grpc
                    | ContractKind::GraphQl
                    | ContractKind::Ws => (&group.consumers, &group.producers),
                    ContractKind::Topic | ContractKind::Temporal => {
                        (&group.producers, &group.consumers)
                    }
                    ContractKind::Table => {
                        if !group.schemas.is_empty() {
                            (&group.consumers, &group.schemas)
                        } else {
                            (&group.consumers, &group.producers)
                        }
                    }
                    _ => continue,
                };
            if from_eps.is_empty() || to_eps.is_empty() {
                continue;
            }

            let label = contract_group_hop_label(group);

            'pair: for f_ep in from_eps.iter() {
                let Some(src_rec) = self.resolve_contract_endpoint_node(f_ep) else {
                    continue;
                };
                if !self.endpoint_allowed(&src_rec, include_tests, exclude_files) {
                    continue;
                }
                for t_ep in to_eps.iter().take(3) {
                    let Some(dst_rec) = self.resolve_contract_endpoint_node(t_ep) else {
                        continue;
                    };
                    if src_rec.nid == dst_rec.nid
                        || !self.endpoint_allowed(&dst_rec, include_tests, exclude_files)
                    {
                        continue;
                    }
                    if seen_pairs.contains(&(src_rec.nid, dst_rec.nid))
                        || !flow_scope.allows(&near, src_rec.nid, dst_rec.nid)
                    {
                        continue;
                    }
                    let touches_ranked = ranked_nids.contains(&src_rec.nid)
                        || ranked_nids.contains(&dst_rec.nid);
                    let priority = match (group.status == ContractStatus::Matched, touches_ranked) {
                        (true, true) => 0,
                        (true, false) => 1,
                        (false, true) => 2,
                        (false, false) => 3,
                    };
                    cands.push(FoldCand {
                        priority,
                        cross_file: src_rec.file_id != dst_rec.file_id,
                        src_rec,
                        dst_rec,
                        callsite_line: f_ep.line,
                        label: label.clone(),
                        registered_at: Some(format!("{}:{}", f_ep.file_path, f_ep.line)),
                    });
                    if priority == 0 {
                        break;
                    }
                    break 'pair;
                }
            }
        }

        cands.sort_by(|a, b| {
            let a_src_fp = self
                .files
                .get(&a.src_rec.file_id)
                .map_or("", |f| f.path.as_str());
            let b_src_fp = self
                .files
                .get(&b.src_rec.file_id)
                .map_or("", |f| f.path.as_str());
            let a_dst_fp = self
                .files
                .get(&a.dst_rec.file_id)
                .map_or("", |f| f.path.as_str());
            let b_dst_fp = self
                .files
                .get(&b.dst_rec.file_id)
                .map_or("", |f| f.path.as_str());
            a.priority
                .cmp(&b.priority)
                .then_with(|| b.cross_file.cmp(&a.cross_file))
                .then_with(|| a_src_fp.cmp(b_src_fp))
                .then_with(|| a.src_rec.start_line.cmp(&b.src_rec.start_line))
                .then_with(|| a.src_rec.qualified_name.cmp(&b.src_rec.qualified_name))
                .then_with(|| a_dst_fp.cmp(b_dst_fp))
                .then_with(|| a.dst_rec.start_line.cmp(&b.dst_rec.start_line))
                .then_with(|| a.dst_rec.qualified_name.cmp(&b.dst_rec.qualified_name))
        });

        let p0_cap = if max_chars > crate::knapsack::DEFAULT_MAX_CHARS {
            (max_chars / 500).max(12)
        } else {
            12
        };
        let mut added_p0 = 0usize;
        let mut added_other = 0usize;
        let mut omitted_p0 = 0usize;
        for cand in cands {
            if cand.priority == 0 {
                if !seen_pairs.insert((cand.src_rec.nid, cand.dst_rec.nid)) {
                    continue;
                }
                if added_p0 >= p0_cap {
                    omitted_p0 += 1;
                    continue;
                }
            } else {
                if added_p0 + added_other >= 4 {
                    continue;
                }
                if !seen_pairs.insert((cand.src_rec.nid, cand.dst_rec.nid)) {
                    continue;
                }
            }
            let from_file = self
                .files
                .get(&cand.src_rec.file_id)
                .map(|f| f.path.clone())
                .unwrap_or_default();
            let to_file = self
                .files
                .get(&cand.dst_rec.file_id)
                .map(|f| f.path.clone())
                .unwrap_or_default();
            if cand.priority > 0
                && !seen_file_labels.insert((from_file.clone(), to_file.clone(), cand.label.clone()))
            {
                continue;
            }
            let same_name = cand.src_rec.name == cand.dst_rec.name;
            let hop = FlowHop {
                from_nid: cand.src_rec.nid,
                from_name: if same_name {
                    cand.src_rec.qualified_name
                } else {
                    cand.src_rec.name
                },
                from_file,
                from_line: cand.src_rec.start_line,
                to_nid: cand.dst_rec.nid,
                to_name: if same_name {
                    cand.dst_rec.qualified_name
                } else {
                    cand.dst_rec.name
                },
                to_file,
                to_line: cand.dst_rec.start_line,
                edge_kind: EdgeKind::Calls,
                callsite_line: cand.callsite_line,
                via: Some(cand.label.clone()),
                when_guard: None,
                observed: false,
                cross_tier: true,
                dynamic: true,
                synthesized: true,
                confidence: ProvenanceTier::Inferred.default_confidence_u8(),
                provenance: ProvenanceTier::Inferred,
                dynamic_label: Some(cand.label),
                registered_at: cand.registered_at,
            };
            let (weakest_confidence, weakest_provenance) = compute_weakest_hop(std::slice::from_ref(&hop));
            flows.push(FlowPath {
                nodes: vec![hop.from_nid, hop.to_nid],
                has_observed: false,
                has_cross_tier: true,
                hops: vec![hop],
                unnamed_bridge_count: 0,
                weakest_confidence,
                weakest_provenance,
            });
            if cand.priority == 0 {
                added_p0 += 1;
            } else {
                added_other += 1;
            }
        }
        if omitted_p0 > 0 {
            warnings.push(format!(
                "{omitted_p0} more cross-tier flow(s) omitted; raise --max-chars or run `pano blast` for the complete caller list"
            ));
        }
        omitted_p0
    }

    /// Fallback for `A ~> B`: synthesize a direct cross-tier `FlowPath` when `srcs` and
    /// Evaluate a 2-leg (`A ~> B`) or multi-leg (`A ~> B ~> C`) strict waypoint flow chain.
    ///
    /// Leg `k` starts strictly from the endpoint(s) actually reached by leg `k - 1`, never
    /// shortcutting around an intermediate waypoint `B`. Each leg respects its own optional
    /// hop-depth modifier (`~>N`, default 8) and traverses `CROSS_TIER` + contract-bridge
    /// edges seamlessly.
    fn trace_waypoint_chain<F>(
        &self,
        leg_nodes: &[Vec<NodeId>],
        leg_max_hops: &[Option<u8>],
        base_opts: &FlowOptions,
        include_tests: bool,
        exclude_files: &HashSet<FileId>,
        allowed_node: F,
    ) -> (Vec<FlowPath>, Vec<String>)
    where
        F: Fn(NodeId) -> bool,
    {
        if leg_nodes.len() < 2 {
            return (Vec::new(), Vec::new());
        }
        let mut warnings: Vec<String> = Vec::new();
        let mut active_paths: Vec<FlowPath> = Vec::new();

        for leg_idx in 0..(leg_nodes.len() - 1) {
            let max_hops = leg_max_hops
                .get(leg_idx)
                .copied()
                .flatten()
                .unwrap_or(base_opts.max_hops)
                .clamp(1, MAX_TRAVERSAL_DEPTH);
            let leg_opts = FlowOptions {
                max_hops,
                max_paths: base_opts.max_paths.max(5),
                max_unnamed_bridges: base_opts.max_unnamed_bridges,
                include_observed: base_opts.include_observed,
                include_cross_tier: base_opts.include_cross_tier,
                slice_budget: base_opts.slice_budget,
            };

            let srcs: Vec<NodeId> = if leg_idx == 0 {
                leg_nodes[0].clone()
            } else {
                let mut reached: Vec<NodeId> = Vec::new();
                for p in &active_paths {
                    if let Some(&end_nid) = p.nodes.last()
                        && !reached.contains(&end_nid)
                    {
                        reached.push(end_nid);
                    }
                }
                reached
            };
            let dsts = &leg_nodes[leg_idx + 1];
            if srcs.is_empty() || dsts.is_empty() {
                if leg_idx == 0 {
                    warnings.push(EMPTY_FLOW_SET.to_string());
                } else {
                    warnings.push(format!(
                        "flow: waypoint leg {} did not reach any valid endpoint",
                        leg_idx + 1
                    ));
                }
                return (Vec::new(), warnings);
            }

            let fr = self.flow_between_nodes(&srcs, dsts, &leg_opts);
            warnings.extend(fr.warnings);
            let mut leg_paths: Vec<FlowPath> = fr
                .paths
                .into_iter()
                .filter(|p| p.nodes.iter().all(|&n| allowed_node(n)))
                .collect();

            // Contract-group fallback when no CSR path connected `srcs` -> `dsts` directly.
            if leg_paths.is_empty()
                && let Some(fp) = self.find_contract_bridge_flow(
                    &srcs,
                    dsts,
                    include_tests,
                    exclude_files,
                )
                && fp.hops.len() <= usize::from(max_hops)
                && fp.nodes.iter().all(|&n| allowed_node(n))
            {
                leg_paths.push(fp);
            }

            if leg_paths.is_empty() {
                return (Vec::new(), warnings);
            }

            if leg_idx == 0 {
                active_paths = leg_paths;
            } else {
                let mut stitched: Vec<FlowPath> = Vec::new();
                let mut seen_node_seqs: HashSet<Vec<NodeId>> = HashSet::new();
                for prefix in &active_paths {
                    let Some(&join_nid) = prefix.nodes.last() else {
                        continue;
                    };
                    for suffix in &leg_paths {
                        if suffix.nodes.first() != Some(&join_nid) || suffix.nodes.len() < 2 {
                            continue;
                        }
                        let mut nodes = prefix.nodes.clone();
                        nodes.extend_from_slice(&suffix.nodes[1..]);
                        if !seen_node_seqs.insert(nodes.clone()) {
                            continue;
                        }
                        let mut hops = prefix.hops.clone();
                        hops.extend(suffix.hops.iter().cloned());
                        let (weakest_confidence, weakest_provenance) = compute_weakest_hop(&hops);
                        stitched.push(FlowPath {
                            nodes,
                            hops,
                            unnamed_bridge_count: prefix.unnamed_bridge_count
                                + suffix.unnamed_bridge_count,
                            has_observed: prefix.has_observed || suffix.has_observed,
                            has_cross_tier: prefix.has_cross_tier || suffix.has_cross_tier,
                            weakest_confidence,
                            weakest_provenance,
                        });
                    }
                }
                stitched.sort_by_key(|p| (p.hops.len(), p.unnamed_bridge_count));
                stitched.truncate(base_opts.max_paths.max(5));
                if stitched.is_empty() {
                    return (Vec::new(), warnings);
                }
                active_paths = stitched;
            }
        }

        active_paths.truncate(base_opts.max_paths.max(1));
        (active_paths, warnings)
    }

    /// `dsts` are linked by a `Matched` or `Drift` [`ContractGroup`] without a CSR edge.
    fn find_contract_bridge_flow(
        &self,
        srcs: &[NodeId],
        dsts: &[NodeId],
        include_tests: bool,
        exclude_files: &HashSet<FileId>,
    ) -> Option<FlowPath> {
        let src_set: HashSet<NodeId> = srcs.iter().copied().collect();
        let dst_set: HashSet<NodeId> = dsts.iter().copied().collect();
        let src_files: HashSet<FileId> = srcs
            .iter()
            .filter_map(|&n| self.get_node(n).map(|r| r.file_id))
            .collect();
        let report = self
            .contracts(&ContractQuery {
                file_ids: Some(src_files),
                ..ContractQuery::default()
            })
            .ok()?;

        for group in &report.groups {
            if !matches!(group.status, ContractStatus::Matched | ContractStatus::Drift) {
                continue;
            }
            let (from_eps, to_eps): (&[ContractEndpoint], &[ContractEndpoint]) =
                match group.contract_type {
                    ContractKind::Http
                    | ContractKind::Grpc
                    | ContractKind::GraphQl
                    | ContractKind::Ws => (&group.consumers, &group.producers),
                    ContractKind::Topic | ContractKind::Temporal => {
                        (&group.producers, &group.consumers)
                    }
                    ContractKind::Table => {
                        if !group.schemas.is_empty() {
                            (&group.consumers, &group.schemas)
                        } else {
                            (&group.consumers, &group.producers)
                        }
                    }
                    _ => continue,
                };
            for f_ep in from_eps {
                let Some(src_rec) = self.resolve_contract_endpoint_node(f_ep) else {
                    continue;
                };
                if !src_set.contains(&src_rec.nid)
                    || !self.endpoint_allowed(&src_rec, include_tests, exclude_files)
                {
                    continue;
                }
                for t_ep in to_eps {
                    let Some(dst_rec) = self.resolve_contract_endpoint_node(t_ep) else {
                        continue;
                    };
                    if !dst_set.contains(&dst_rec.nid)
                        || !self.endpoint_allowed(&dst_rec, include_tests, exclude_files)
                    {
                        continue;
                    }
                    let label = contract_group_hop_label(group);
                    let from_file = self
                        .files
                        .get(&src_rec.file_id)
                        .map(|f| f.path.clone())
                        .unwrap_or_default();
                    let to_file = self
                        .files
                        .get(&dst_rec.file_id)
                        .map(|f| f.path.clone())
                        .unwrap_or_default();
                    let hop = FlowHop {
                        from_nid: src_rec.nid,
                        from_name: src_rec.name,
                        from_file,
                        from_line: src_rec.start_line,
                        to_nid: dst_rec.nid,
                        to_name: dst_rec.name,
                        to_file,
                        to_line: dst_rec.start_line,
                        edge_kind: EdgeKind::Calls,
                        callsite_line: f_ep.line,
                        via: Some(label.clone()),
                        when_guard: None,
                        observed: false,
                        cross_tier: true,
                        dynamic: true,
                        synthesized: true,
                        confidence: ProvenanceTier::Inferred.default_confidence_u8(),
                        provenance: ProvenanceTier::Inferred,
                        dynamic_label: Some(label),
                        registered_at: Some(format!("{}:{}", f_ep.file_path, f_ep.line)),
                    };
                    let (weakest_confidence, weakest_provenance) =
                        compute_weakest_hop(std::slice::from_ref(&hop));
                    return Some(FlowPath {
                        nodes: vec![hop.from_nid, hop.to_nid],
                        has_observed: false,
                        has_cross_tier: true,
                        hops: vec![hop],
                        unnamed_bridge_count: 0,
                        weakest_confidence,
                        weakest_provenance,
                    });
                }
            }
        }
        None
    }

    /// Compute automatic call flows AND synthesized / dynamic-dispatch links for both bare
    /// symbol bags and scoped queries (`file:... & ~test: & (...)`).
    #[allow(clippy::too_many_arguments)]
    fn compute_auto_flows(
        &self,
        tokens: &[&str],
        ranked: &[RankedMatch],
        scope: Option<&RoaringBitmap>,
        scope_files: Option<&HashSet<FileId>>,
        exclude_files: Option<&HashSet<FileId>>,
        include_tests: bool,
        opts: &FindOptions,
        flow_scope: &ContractFlowScope<'_>,
    ) -> Vec<FlowPath> {
        let mut flows: Vec<FlowPath> = Vec::new();
        let mut flow_seen: HashSet<Vec<NodeId>> = HashSet::new();

        let node_in_scope = |nid: NodeId| -> bool {
            if scope.is_some_and(|bm| !bm.contains(nid.raw())) {
                return false;
            }
            let Some(rec) = self.get_node(nid) else {
                return false;
            };
            if scope_files.is_some_and(|sf| !sf.contains(&rec.file_id)) {
                return false;
            }
            if exclude_files.is_some_and(|ef| ef.contains(&rec.file_id)) {
                return false;
            }
            if !include_tests
                && ((rec.flags & NODE_FLAG_TEST) != 0
                    || self.files.get(&rec.file_id).is_some_and(|f| f.is_test)
                    || is_inline_test_symbol(&rec.qualified_name))
            {
                return false;
            }
            true
        };

        // For `EdgeFlags::CROSS_TIER` edges whose anchor is in scope, relax the positive
        // `scope_files` / `scope` restriction on the far endpoint so scoped frontend queries
        // (`file:frontend/* & ~test:`) still surface cross-language backend bridges — while
        // strictly enforcing `include_tests` (`~test:`) and explicit `exclude_files` (`~file:`).
        let cross_tier_peer_allowed = |nid: NodeId| -> bool {
            let Some(rec) = self.get_node(nid) else {
                return false;
            };
            if exclude_files.is_some_and(|ef| ef.contains(&rec.file_id)) {
                return false;
            }
            if !include_tests
                && ((rec.flags & NODE_FLAG_TEST) != 0
                    || self.files.get(&rec.file_id).is_some_and(|f| f.is_test)
                    || is_inline_test_symbol(&rec.qualified_name))
            {
                return false;
            }
            true
        };

        // Stage A: Pairwise & first-to-last raw-token call flows when >= 2 symbol tokens exist.
        if tokens.len() >= 2 {
            let token_groups: Vec<Vec<NodeId>> = tokens
                .iter()
                .filter(|t| !is_file_like_token(t))
                .map(|t| {
                    let mut cands: Vec<NodeId> = self
                        .lookup_symbol_nodes(t)
                        .into_iter()
                        .filter(|&nid| node_in_scope(nid))
                        .collect();
                    cands.sort_by_key(|&nid| {
                        let Some(rec) = self.get_node(nid) else {
                            return (3u8, 1u8, 1u8, String::new(), u32::MAX, String::new(), u8::MAX);
                        };
                        let kind_rank = if is_definition_kind(rec.kind) {
                            0u8
                        } else if matches!(
                            rec.kind,
                            NodeKind::Import
                                | NodeKind::Export
                                | NodeKind::Parameter
                                | NodeKind::File
                        ) {
                            2u8
                        } else {
                            1u8
                        };
                        let fp = self.files.get(&rec.file_id).map_or("", |f| f.path.as_str());
                        let non_core = u8::from(path_is_non_core(fp));
                        let is_test = u8::from(
                            (rec.flags & NODE_FLAG_TEST) != 0
                                || self.files.get(&rec.file_id).is_some_and(|f| f.is_test),
                        );
                        (
                            kind_rank,
                            non_core,
                            is_test,
                            fp.to_owned(),
                            rec.start_line,
                            rec.qualified_name,
                            rec.kind as u8,
                        )
                    });
                    cands.truncate(12);
                    cands
                })
                .filter(|v| !v.is_empty())
                .collect();

            if token_groups.len() >= 2 {
                let flow_opts = FlowOptions {
                    max_hops: 6,
                    max_paths: 3,
                    max_unnamed_bridges: Some(1),
                    include_observed: true,
                    include_cross_tier: true,
                    slice_budget: opts.slice_budget,
                };
                for win in token_groups.windows(2) {
                    let fr = self.flow_between_nodes(&win[0], &win[1], &flow_opts);
                    for p in fr.paths {
                        if flow_seen.insert(p.nodes.clone()) {
                            flows.push(p);
                        }
                    }
                }
                // Also try first-to-last if 3+ tokens and pairwise left a gap.
                if flows.is_empty() && token_groups.len() >= 3 {
                    let fr = self.flow_between_nodes(
                        &token_groups[0],
                        &token_groups[token_groups.len() - 1],
                        &flow_opts,
                    );
                    for p in fr.paths {
                        if flow_seen.insert(p.nodes.clone()) {
                            flows.push(p);
                        }
                    }
                }
            }
        }

        // Stage B: NL fallback — when pairwise raw-token flow found 0 paths, first scan direct
        // 1-hop traversable edges among all top 25 ranked definitions (O(25) neighbor lookups),
        // then search short <=3-hop call paths among the top 12 distinct ranked definitions.
        if flows.is_empty() && ranked.len() >= 2 {
            let all_defs: Vec<NodeId> = ranked
                .iter()
                .filter(|m| {
                    is_definition_kind(m.detail.kind)
                        && !matches!(
                            m.detail.kind,
                            NodeKind::File
                                | NodeKind::Import
                                | NodeKind::Export
                                | NodeKind::Parameter
                        )
                        && (include_tests || !m.detail.is_test)
                })
                .map(|m| m.detail.nid)
                .take(25)
                .collect();
            let all_def_set: HashSet<NodeId> = all_defs.iter().copied().collect();
            let direct_opts = FlowOptions {
                max_hops: 1,
                max_paths: 2,
                max_unnamed_bridges: Some(0),
                include_observed: true,
                include_cross_tier: true,
                slice_budget: Duration::from_millis(5),
            };
            'direct: for &src in &all_defs {
                if !node_in_scope(src) {
                    continue;
                }
                let mut fwd = self.forward_neighbors(src);
                fwd.sort_by(|a, b| {
                    self.canonical_node_sort_key(a.peer)
                        .cmp(&self.canonical_node_sort_key(b.peer))
                        .then_with(|| (a.kind as u8).cmp(&(b.kind as u8)))
                        .then_with(|| a.callsite_line.cmp(&b.callsite_line))
                });
                for edge in fwd {
                    if edge.peer == src
                        || !all_def_set.contains(&edge.peer)
                        || !is_flow_traversable_edge(&edge, &direct_opts)
                        || !node_in_scope(edge.peer)
                    {
                        continue;
                    }
                    let trace = vec![(src, None), (edge.peer, Some(edge))];
                    if let Some(fp) = self.materialize_flow_path(&trace, 0)
                        && flow_seen.insert(fp.nodes.clone())
                    {
                        flows.push(fp);
                        if flows.len() >= 2 {
                            break 'direct;
                        }
                    }
                }
            }
            let top_defs: Vec<NodeId> = all_defs.into_iter().take(12).collect();
            if flows.is_empty() && top_defs.len() >= 2 {
                let short_opts = FlowOptions {
                    max_hops: 3,
                    max_paths: 2,
                    max_unnamed_bridges: Some(1),
                    include_observed: true,
                    include_cross_tier: true,
                    slice_budget: Duration::from_millis(5),
                };
                let mut pairs_checked = 0usize;
                'outer: for (i, &src) in top_defs.iter().enumerate() {
                    let dsts: Vec<NodeId> = top_defs
                        .iter()
                        .enumerate()
                        .filter(|&(j, _)| j != i)
                        .map(|(_, &n)| n)
                        .collect();
                    if dsts.is_empty() {
                        continue;
                    }
                    pairs_checked += 1;
                    let fr = self.flow_between_nodes(&[src], &dsts, &short_opts);
                    for p in fr.paths {
                        if p.hops.iter().all(|h| {
                            node_in_scope(h.from_nid) && node_in_scope(h.to_nid)
                        }) && flow_seen.insert(p.nodes.clone())
                        {
                            flows.push(p);
                            if flows.len() >= 2 {
                                break 'outer;
                            }
                        }
                    }
                    if pairs_checked >= 8 {
                        break;
                    }
                }
            }
        }

        // Stage C: Synthesized / Dynamic-Dispatch Links among top matched symbols and symbols
        // in top matched files (renders <Component>, Next proxy matchers, route handlers,
        // callbacks, queue jobs, event bindings, cross-tier hops).
        let mut chain_edges: HashSet<(NodeId, NodeId)> = HashSet::new();
        for fp in &flows {
            for hop in &fp.hops {
                chain_edges.insert((hop.from_nid, hop.to_nid));
            }
        }

        let mut anchor_nids: Vec<NodeId> = Vec::new();
        let mut anchor_seen: HashSet<NodeId> = HashSet::new();
        let mut matched_nids: HashSet<NodeId> = HashSet::new();
        let mut matched_files: HashSet<FileId> = HashSet::new();

        for m in ranked.iter().take(12) {
            matched_nids.insert(m.detail.nid);
            matched_files.insert(m.detail.file_id);
            if anchor_seen.insert(m.detail.nid) {
                anchor_nids.push(m.detail.nid);
            }
        }
        // Also collect principal / component / route definitions inside the top 6 matched files
        // so file-level dynamic dispatch (Next.js `Page -> renders <X>`, `route -> proxy`)
        // surfaces even when the query matched a sibling hook or helper in that file.
        let mut top_files: Vec<FileId> = Vec::new();
        for m in ranked {
            if !top_files.contains(&m.detail.file_id) {
                top_files.push(m.detail.file_id);
                if top_files.len() >= 6 {
                    break;
                }
            }
        }
        for fid in &top_files {
            for nid in self.nodes_in_file_fast(*fid, 24) {
                if anchor_nids.len() >= 48 {
                    break;
                }
                if !anchor_seen.contains(&nid) && node_in_scope(nid) {
                    if let Some(rec) = self.get_node(nid) {
                        if matches!(
                            rec.kind,
                            NodeKind::Function
                                | NodeKind::Method
                                | NodeKind::Component
                                | NodeKind::Route
                                | NodeKind::Class
                                | NodeKind::Constant
                                | NodeKind::Variable
                        ) {
                            anchor_seen.insert(nid);
                            anchor_nids.push(nid);
                        }
                    }
                }
            }
        }
        // Also check route/proxy nodes in the same top directories when scoped or matched.
        let mut top_dirs: HashSet<&str> = HashSet::new();
        for fid in &top_files {
            if let Some(fe) = self.files.get(fid) {
                if let Some((dir, _)) = fe.path.rsplit_once('/') {
                    top_dirs.insert(dir);
                }
            }
        }
        if !top_dirs.is_empty() && anchor_nids.len() < 48 {
            let mut sorted_files: Vec<(FileId, &FileEntry)> =
                self.files.iter().map(|(&fid, fe)| (fid, fe)).collect();
            sorted_files.sort_by(|(_, a), (_, b)| a.path.cmp(&b.path));
            for (fid, fe) in sorted_files {
                if anchor_nids.len() >= 48 {
                    break;
                }
                if matched_files.contains(&fid) {
                    continue;
                }
                if scope_files.is_some_and(|sf| !sf.contains(&fid))
                    || exclude_files.is_some_and(|ef| ef.contains(&fid))
                    || (!include_tests && fe.is_test)
                {
                    continue;
                }
                let base_low = fe.path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
                let is_route_or_page = base_low.starts_with("page.")
                    || base_low.starts_with("route.")
                    || base_low.starts_with("+server.")
                    || base_low.starts_with("+page.")
                    || base_low.starts_with("proxy.")
                    || base_low.starts_with("middleware.");
                if is_route_or_page {
                    let same_dir = fe
                        .path
                        .rsplit_once('/')
                        .is_some_and(|(d, _)| top_dirs.contains(d));
                    let dir_overlap = top_dirs.iter().any(|td| {
                        let leaf = td.rsplit('/').next().unwrap_or(td);
                        leaf.len() >= 4 && fe.path.to_ascii_lowercase().contains(leaf)
                    });
                    if same_dir || dir_overlap {
                        for nid in self.nodes_in_file_fast(fid, 8) {
                            if anchor_nids.len() >= 48 {
                                break;
                            }
                            if anchor_seen.insert(nid) && node_in_scope(nid) {
                                anchor_nids.push(nid);
                            }
                        }
                    }
                }
            }
        }

        struct SynthCandidate {
            src: NodeId,
            dst: NodeId,
            edge: AdjacentEdge,
            label: String,
            registered_at: Option<String>,
            low_value: bool,
            weight: u8,
            turn: usize,
        }

        let near = self.contract_flow_anchors(ranked);
        let mut synth_links: Vec<SynthCandidate> = Vec::new();
        let mut seen_pair: HashSet<(NodeId, NodeId)> = HashSet::new();
        let mut turns: HashMap<(NodeId, bool, u8), usize> = HashMap::new();

        for &anchor in &anchor_nids {
            let mut fwd = self.forward_neighbors(anchor);
            fwd.sort_by(|a, b| {
                self.canonical_node_sort_key(a.peer)
                    .cmp(&self.canonical_node_sort_key(b.peer))
                    .then_with(|| (a.kind as u8).cmp(&(b.kind as u8)))
                    .then_with(|| a.callsite_line.cmp(&b.callsite_line))
            });
            let mut rev = self.reverse_neighbors(anchor);
            rev.sort_by(|a, b| {
                self.canonical_node_sort_key(a.peer)
                    .cmp(&self.canonical_node_sort_key(b.peer))
                    .then_with(|| (a.kind as u8).cmp(&(b.kind as u8)))
                    .then_with(|| a.callsite_line.cmp(&b.callsite_line))
            });
            for (is_fwd, edges) in [(true, fwd), (false, rev)] {
                for edge in edges {
                    if edge.kind == EdgeKind::Contains {
                        continue;
                    }
                    let (src, dst) = if is_fwd {
                        (anchor, edge.peer)
                    } else {
                        (edge.peer, anchor)
                    };
                    if src == dst || chain_edges.contains(&(src, dst)) {
                        continue;
                    }
                    if edge.flags.contains(EdgeFlags::CROSS_TIER)
                        && !flow_scope.allows(&near, src, dst)
                    {
                        continue;
                    }
                    let is_flagged_synth = edge.flags.contains(EdgeFlags::SYNTHESIZED)
                        || edge.flags.contains(EdgeFlags::DYNAMIC)
                        || edge.flags.contains(EdgeFlags::CROSS_TIER);
                    let ann = if is_flagged_synth {
                        self.edge_annotation(src, dst, edge.kind)
                    } else {
                        None
                    };
                    let has_synth = is_flagged_synth
                        || ann.as_ref().is_some_and(|a| a.synth_by.is_some());
                    if !has_synth {
                        continue;
                    }
                    if !seen_pair.insert((src, dst)) {
                        continue;
                    }
                    // Respect scope & test exclusions on the other endpoint too.
                    // For CROSS_TIER edges, relax positive `file:` scope on the far endpoint
                    // while still strictly enforcing `~test:` and explicit `~file:` exclusions.
                    let other = if is_fwd { dst } else { src };
                    let other_ok = if edge.flags.contains(EdgeFlags::CROSS_TIER) {
                        cross_tier_peer_allowed(other)
                    } else {
                        node_in_scope(other)
                    };
                    if !other_ok {
                        continue;
                    }
                    let Some(src_rec) = self.get_node(src) else {
                        continue;
                    };
                    let Some(dst_rec) = self.get_node(dst) else {
                        continue;
                    };
                    let other_rec = if is_fwd { &dst_rec } else { &src_rec };
                    let other_path = self
                        .files
                        .get(&other_rec.file_id)
                        .map_or("", |f| f.path.as_str());
                    let low_value = !matched_nids.contains(&other)
                        && (path_is_non_core(other_path)
                            || other_path.contains(".stories.")
                            || other_path.contains("/.storybook/"));
                    let w = |nid: NodeId, fid: FileId| -> u8 {
                        if matched_nids.contains(&nid) {
                            3
                        } else if matched_files.contains(&fid) {
                            2
                        } else {
                            0
                        }
                    };
                    let weight = w(src, src_rec.file_id) + w(dst, dst_rec.file_id);
                    let (label, registered_at) = ann
                        .as_ref()
                        .and_then(describe_synthesized_hop)
                        .unwrap_or_else(|| {
                            let fallback = if edge.flags.contains(EdgeFlags::CROSS_TIER) {
                                "cross-tier".to_string()
                            } else if edge.flags.contains(EdgeFlags::DYNAMIC) {
                                "dynamic dispatch".to_string()
                            } else {
                                "synthesized".to_string()
                            };
                            (fallback, ann.as_ref().and_then(|a| a.registered_at.clone()))
                        });
                    let turn_entry = turns.entry((anchor, low_value, weight)).or_insert(0);
                    let turn = *turn_entry;
                    *turn_entry += 1;
                    synth_links.push(SynthCandidate {
                        src,
                        dst,
                        edge,
                        label,
                        registered_at,
                        low_value,
                        weight,
                        turn,
                    });
                }
            }
        }

        synth_links.sort_by(|a, b| {
            let a_ct = a.edge.flags.contains(EdgeFlags::CROSS_TIER);
            let b_ct = b.edge.flags.contains(EdgeFlags::CROSS_TIER);
            a.low_value
                .cmp(&b.low_value)
                .then_with(|| b_ct.cmp(&a_ct))
                .then_with(|| b.weight.cmp(&a.weight))
                .then_with(|| a.turn.cmp(&b.turn))
                .then_with(|| {
                    self.canonical_node_sort_key(a.src)
                        .cmp(&self.canonical_node_sort_key(b.src))
                })
                .then_with(|| {
                    self.canonical_node_sort_key(a.dst)
                        .cmp(&self.canonical_node_sort_key(b.dst))
                })
        });

        let mut shown_labels: HashSet<String> = HashSet::new();
        let mut synth_added = 0usize;
        for cand in synth_links {
            if synth_added >= 6 {
                break;
            }
            let Some(src_rec) = self.get_node(cand.src) else {
                continue;
            };
            let Some(dst_rec) = self.get_node(cand.dst) else {
                continue;
            };
            let dedup_key = format!("{}->{}|{}", src_rec.name, dst_rec.name, cand.label);
            if !shown_labels.insert(dedup_key) {
                continue;
            }
            let from_file = self
                .files
                .get(&src_rec.file_id)
                .map(|f| f.path.clone())
                .unwrap_or_default();
            let to_file = self
                .files
                .get(&dst_rec.file_id)
                .map(|f| f.path.clone())
                .unwrap_or_default();
            let same_name = src_rec.name == dst_rec.name;
            let hop = FlowHop {
                from_nid: cand.src,
                from_name: if same_name {
                    src_rec.qualified_name
                } else {
                    src_rec.name
                },
                from_file,
                from_line: src_rec.start_line,
                to_nid: cand.dst,
                to_name: if same_name {
                    dst_rec.qualified_name
                } else {
                    dst_rec.name
                },
                to_file,
                to_line: dst_rec.start_line,
                edge_kind: cand.edge.kind,
                callsite_line: cand.edge.callsite_line,
                via: Some(cand.label.clone()),
                when_guard: None,
                observed: cand.edge.flags.contains(EdgeFlags::OBSERVED),
                cross_tier: cand.edge.flags.contains(EdgeFlags::CROSS_TIER),
                dynamic: true,
                synthesized: true,
                confidence: if cand.edge.confidence == 0 {
                    cand.edge.flags.provenance().default_confidence_u8()
                } else {
                    cand.edge.confidence.min(100)
                },
                provenance: cand.edge.flags.provenance(),
                dynamic_label: Some(cand.label),
                registered_at: cand.registered_at,
            };
            let nodes = vec![cand.src, cand.dst];
            if flow_seen.insert(nodes.clone()) {
                let (weakest_confidence, weakest_provenance) =
                    compute_weakest_hop(std::slice::from_ref(&hop));
                flows.push(FlowPath {
                    nodes,
                    has_observed: hop.observed,
                    has_cross_tier: hop.cross_tier,
                    hops: vec![hop],
                    unnamed_bridge_count: 0,
                    weakest_confidence,
                    weakest_provenance,
                });
                synth_added += 1;
            }
        }

        flows
    }

    /// Corpus-frequency Ronin vocabulary (cached lazily on first use).
    #[must_use]
    pub fn ronin_vocab(&self) -> &crate::bm25f::RoninVocab {
        self.ronin_vocab.get_or_init(|| {
            let mut texts: Vec<String> = Vec::new();
            let mut fids: Vec<FileId> = self.files.keys().copied().collect();
            fids.sort_unstable();
            for fid in &fids {
                if let Some(fe) = self.files.get(fid) {
                    texts.push(fe.path.clone());
                }
            }
            let mut nids = self.all_live_node_ids();
            nids.sort_unstable();
            for nid in nids.into_iter().take(12_000) {
                if let Some(rec) = self.get_node(nid)
                    && !matches!(rec.kind, NodeKind::File | NodeKind::Import | NodeKind::Export)
                {
                    texts.push(rec.name);
                }
            }
            crate::bm25f::RoninVocab::from_corpus_symbols(texts.iter().map(String::as_str))
        })
    }

    /// Look up corpus document frequency `df(term)` for `terms` in deterministic sorted order.
    ///
    /// Uses `file_content_vocab` (`fts5vocab`) on D1 DB v3, falling back cleanly when
    /// running against a legacy v18 DB or empty vocab table.
    #[must_use]
    pub fn query_terms_df_sorted(&self, terms: &[String]) -> BTreeMap<String, usize> {
        let mut out = BTreeMap::new();
        if let EngineBackend::D1(d1) = &self.backend {
            let raw = d1.db.query_terms_df(terms);
            for (k, v) in raw {
                if v > 0 {
                    out.insert(k, v);
                }
            }
        }
        out
    }

    /// Resolve a file's [`crate::bm25f::FileKind`] from `file_bm25_stats` when populated,
    /// falling back deterministically to path-based classification.
    #[must_use]
    pub fn file_kind_for(&self, fid: FileId) -> crate::bm25f::FileKind {
        if let EngineBackend::D1(d1) = &self.backend {
            let stats = d1.db.load_file_bm25_stats(&[fid]);
            if let Some(st) = stats.get(&fid) {
                return crate::bm25f::FileKind::from_u8(st.file_kind);
            }
        }
        match self.files.get(&fid) {
            Some(fe) => crate::bm25f::FileKind::from_path(&fe.path, fe.is_test, fe.is_generated),
            None => crate::bm25f::FileKind::Other,
        }
    }

    /// Native pre-saturation 2-stage BM25F retrieval (`W1.1`) with 0 float64 drift.
    ///
    /// - Stage 1 scores candidate files using `file_bm25_stats` + `file_content_vocab`
    ///   (with deterministic fallback when unpopulated).
    /// - Stage 2 scores AST symbol spans inside the top candidate files.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn bm25f_two_stage_rank(
        &self,
        raw_query: &str,
        seed_files: &BTreeSet<FileId>,
        include_tests: bool,
        include_gen: bool,
        scope_files: Option<&HashSet<FileId>>,
        exclude_files: Option<&HashSet<FileId>>,
        top_files_cap: usize,
    ) -> (
        Vec<crate::bm25f::Bm25fScore>,
        Vec<crate::bm25f::Bm25fScore>,
        crate::bm25f::PreparedQuery,
    ) {
        let vocab = self.ronin_vocab();
        let doc_stem = crate::bm25f::doc_stem_enabled();
        let pq = crate::bm25f::PreparedQuery::prepare(raw_query, vocab, doc_stem);
        if pq.all_sorted_terms.is_empty() {
            return (Vec::new(), Vec::new(), pq);
        }

        // Gather candidate files in deterministic sorted `FileId` order.
        let mut cand_fids: BTreeSet<FileId> = seed_files.clone();
        let mut fts_terms: Vec<String> = Vec::new();
        for t in &pq.all_sorted_terms {
            if let Some(safe) = crate::bm25f::sanitize_fts5_term(t)
                && !fts_terms.contains(&safe)
            {
                fts_terms.push(safe);
                if fts_terms.len() >= 12 {
                    break;
                }
            }
        }
        if !fts_terms.is_empty() {
            let fts_q = fts_terms.join(" OR ");
            for (fid, _) in self.file_content_bm25(&fts_q, 64) {
                cand_fids.insert(fid);
            }
        }
        // For small/medium repositories (<= 128 files), include all in-scope files so
        // punctuation-only or Ronin-only hits are never missed by FTS5 tokenization.
        if self.files.len() <= 128 {
            for &fid in self.files.keys() {
                cand_fids.insert(fid);
            }
        }

        let allowed_file = |fid: FileId| -> bool {
            let Some(fe) = self.files.get(&fid) else {
                return false;
            };
            if scope_files.is_some_and(|sf| !sf.contains(&fid))
                || exclude_files.is_some_and(|ef| ef.contains(&fid))
            {
                return false;
            }
            if !include_tests && fe.is_test {
                return false;
            }
            if !include_gen && fe.is_generated {
                return false;
            }
            true
        };
        let ordered_fids: Vec<FileId> = cand_fids.into_iter().filter(|&f| allowed_file(f)).collect();
        if ordered_fids.is_empty() {
            return (Vec::new(), Vec::new(), pq);
        }

        let (corpus_override, stats_by_fid, ext_df) = match &self.backend {
            EngineBackend::D1(d1) => {
                let avgs = d1.db.bm25_corpus_averages();
                let stats = d1.db.load_file_bm25_stats(&ordered_fids);
                let df = self.query_terms_df_sorted(&pq.all_sorted_terms);
                (
                    if avgs.0 > 0 { Some(avgs) } else { None },
                    stats,
                    df,
                )
            }
            EngineBackend::Legacy(_) => (None, HashMap::new(), BTreeMap::new()),
        };

        // Stage 1: build file-level BM25F documents in ascending `FileId` order.
        let mut stage1_docs: Vec<crate::bm25f::Bm25fDocument> =
            Vec::with_capacity(ordered_fids.len());
        let mut file_cached_lines: BTreeMap<FileId, Vec<(u32, String)>> = BTreeMap::new();
        for &fid in &ordered_fids {
            let Some(fe) = self.files.get(&fid) else {
                continue;
            };
            let fk = crate::bm25f::FileKind::from_path(&fe.path, fe.is_test, fe.is_generated);
            let mut sym_names: Vec<String> = Vec::new();
            let mut sigdoc_buf = String::new();
            for nid in self.nodes_in_file_fast(fid, 64) {
                if let Some(rec) = self.get_node(nid)
                    && !matches!(
                        rec.kind,
                        NodeKind::File | NodeKind::Import | NodeKind::Export | NodeKind::Parameter
                    )
                {
                    sym_names.push(rec.name);
                    if !rec.qualified_name.is_empty() {
                        sym_names.push(rec.qualified_name);
                    }
                    if let Some(det) = self.get_node_detail(nid) {
                        if let Some(sig) = det.signature {
                            sigdoc_buf.push_str(&sig);
                            sigdoc_buf.push(' ');
                        }
                        if let Some(doc) = det.docstring {
                            sigdoc_buf.push_str(&doc);
                            sigdoc_buf.push(' ');
                        }
                    }
                }
            }
            let content_lines = self.read_source_lines(&fe.path, 1, 200).unwrap_or_default();
            let mut content_buf = String::new();
            for (_, line) in &content_lines {
                if content_buf.len() >= 8192 {
                    break;
                }
                content_buf.push_str(line);
                content_buf.push('\n');
            }
            file_cached_lines.insert(fid, content_lines);

            let sym_refs: Vec<&str> = sym_names.iter().map(String::as_str).collect();
            let file_nid = self.file_node_id(fid).unwrap_or(NodeId(fid.raw()));
            stage1_docs.push(crate::bm25f::Bm25fDocument::build(
                fid,
                file_nid,
                &fe.path,
                &sym_refs,
                &sigdoc_buf,
                &content_buf,
                fk,
                vocab,
                doc_stem,
                stats_by_fid.get(&fid),
            ));
        }

        let stage1_corpus = crate::bm25f::Bm25fCorpusStats::from_documents(
            &stage1_docs,
            corpus_override,
            if ext_df.is_empty() { None } else { Some(&ext_df) },
        );
        let mut stage1_scores = crate::bm25f::score_documents(&pq, &stage1_docs, &stage1_corpus);
        let cap = top_files_cap.max(1);
        stage1_scores.truncate(cap);

        // Stage 2: score AST symbol spans inside the top candidate files.
        let mut stage2_docs: Vec<crate::bm25f::Bm25fDocument> = Vec::new();
        let top_fids: BTreeSet<FileId> = stage1_scores.iter().map(|s| s.file_id).collect();
        for fid in top_fids {
            let Some(fe) = self.files.get(&fid) else {
                continue;
            };
            let fk = stats_by_fid
                .get(&fid)
                .map(|st| crate::bm25f::FileKind::from_u8(st.file_kind))
                .unwrap_or_else(|| {
                    crate::bm25f::FileKind::from_path(&fe.path, fe.is_test, fe.is_generated)
                });
            let lines = file_cached_lines.get(&fid);
            for nid in self.nodes_in_file_fast(fid, 128) {
                let Some(rec) = self.get_node(nid) else {
                    continue;
                };
                if matches!(
                    rec.kind,
                    NodeKind::File | NodeKind::Import | NodeKind::Export | NodeKind::Parameter
                ) {
                    continue;
                }
                if !include_tests
                    && ((rec.flags & NODE_FLAG_TEST) != 0
                        || is_inline_test_symbol(&rec.qualified_name))
                {
                    continue;
                }
                if !include_gen && (rec.flags & NODE_FLAG_GENERATED) != 0 {
                    continue;
                }
                let mut sigdoc_buf = String::new();
                if let Some(det) = self.get_node_detail(nid) {
                    if let Some(sig) = det.signature {
                        sigdoc_buf.push_str(&sig);
                        sigdoc_buf.push(' ');
                    }
                    if let Some(doc) = det.docstring {
                        sigdoc_buf.push_str(&doc);
                    }
                }
                let mut body_buf = String::new();
                if let Some(file_lines) = lines {
                    let lo = rec.start_line.max(1);
                    let hi = rec.end_line.max(lo).min(lo.saturating_add(80));
                    for (ln, text) in file_lines {
                        if *ln >= lo && *ln <= hi {
                            body_buf.push_str(text);
                            body_buf.push('\n');
                            if body_buf.len() >= 2048 {
                                break;
                            }
                        }
                    }
                }
                let syms = [rec.name.as_str(), rec.qualified_name.as_str()];
                stage2_docs.push(crate::bm25f::Bm25fDocument::build(
                    fid,
                    nid,
                    &fe.path,
                    &syms,
                    &sigdoc_buf,
                    &body_buf,
                    fk,
                    vocab,
                    doc_stem,
                    None,
                ));
            }
        }

        let stage2_corpus = crate::bm25f::Bm25fCorpusStats::from_documents(
            &stage2_docs,
            None,
            if ext_df.is_empty() { None } else { Some(&ext_df) },
        );
        let stage2_scores = crate::bm25f::score_documents(&pq, &stage2_docs, &stage2_corpus);
        (stage1_scores, stage2_scores, pq)
    }

    #[allow(clippy::too_many_lines)]
    #[allow(clippy::too_many_arguments)]
    fn rank_symbol_bag(
        &self,
        raw_query: &str,
        tokens: &[&str],
        include_tests_arg: bool,
        hard_exclude_tests: bool,
        include_gen: bool,
        scope: Option<&RoaringBitmap>,
        scope_files: Option<&HashSet<FileId>>,
        exclude_files: Option<&HashSet<FileId>>,
        scope_prefix: Option<&str>,
        literal_hits_out: &mut Vec<LiteralHit>,
        missing_symbols_out: &mut Vec<String>,
        evidence_out: &mut BagEvidence,
    ) -> Vec<RankedMatch> {
        let include_tests = !hard_exclude_tests
            && (include_tests_arg
                || tokens.iter().any(|t| {
                    let l = t.to_ascii_lowercase();
                    l == "test"
                        || l == "tests"
                        || l == "spec"
                        || l.ends_with("_test.go")
                        || l.contains(".test.")
                        || l.contains(".spec.")
                }));
        let wants_non_core = tokens.iter().any(|t| is_non_core_query_token(t));
        let wants_route = tokens.iter().any(|t| t.starts_with('/') && t.len() >= 2);
        let project_tokens = self.project_name_tokens();
        let is_proj_tok = |t: &str| -> bool {
            let low = t.to_ascii_lowercase();
            let compact: String = low.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
            project_tokens.contains(&low) || project_tokens.contains(&compact)
        };
        let is_pure_proj_tok = |t: &str| -> bool {
            if !is_proj_tok(t) {
                return false;
            }
            // Only hyphenated/underscored compound names (`talotrace-connect`, `mytool_cli`)
            // carry a non-project subcommand word; single PascalCase/plain tokens like
            // `FastAPI` or `termctl` that equal the repo name are pure project tokens.
            if !t.contains('-') && !t.contains('_') {
                return true;
            }
            let ws = split_identifier_words_ordered(t);
            ws.len() <= 1 || !ws.iter().any(|w| w.len() >= 3 && !is_proj_tok(w))
        };
        let non_proj_count = tokens
            .iter()
            .filter(|t| !is_pure_proj_tok(t) && !is_file_like_token(t))
            .count();

        let pascal_tokens: Vec<String> = tokens
            .iter()
            .filter(|t| is_pascal_case(t) && (non_proj_count == 0 || !is_proj_tok(t)))
            .map(|t| t.to_ascii_lowercase())
            .collect();

        #[derive(Default)]
        struct CandAccum {
            base_score: i32,
            /// Distinct `(tok_idx, per_token_best_score)` matched by this candidate.
            matched_tokens: Vec<(usize, i32)>,
            /// Query tokens matched directly on this symbol's own name/qualified name
            /// (distinct from file-path or body-BM25 credits).
            symbol_matched_tokens: HashSet<usize>,
            reasons: Vec<String>,
            matched_lines: Vec<u32>,
        }

        impl CandAccum {
            /// Credit query token `ti` with `pts`, keeping only the strongest credit per token.
            fn credit(&mut self, ti: usize, pts: i32) -> bool {
                if let Some(entry) = self.matched_tokens.iter_mut().find(|(t, _)| *t == ti) {
                    if pts > entry.1 {
                        self.base_score += pts - entry.1;
                        entry.1 = pts;
                        return true;
                    }
                    return false;
                }
                self.matched_tokens.push((ti, pts));
                self.base_score += pts;
                true
            }
        }

        let mut cand_map: HashMap<NodeId, CandAccum> = HashMap::new();
        let mut file_token_matches: Vec<(usize, &str, HashSet<FileId>)> = Vec::new();
        let mut unmatched_tokens: Vec<&str> = Vec::new();
        // Track tokens that achieved a direct exact / cross-case / qualified / route / file match
        // (distinct from loose `subword` fallbacks) so absent identifier-shaped query symbols can
        // be reported honestly via `MISSING:`.
        let mut direct_hit_tokens: HashSet<usize> = HashSet::new();
        let mut tok_candidate_df: Vec<usize> = vec![0; tokens.len()];

        let record_tok = |map: &mut HashMap<NodeId, (i32, &'static str)>,
                          nid: NodeId,
                          pts: i32,
                          tag: &'static str| {
            map.entry(nid)
                .and_modify(|e| {
                    if pts > e.0 {
                        *e = (pts, tag);
                    }
                })
                .or_insert((pts, tag));
        };

        // On long NL questions (`>= 5` tokens), drop generic English verb `"handle"` from
        // BM25 / exact-boost dilution while still keeping it for short symbol queries (`app handle`).
        let is_nl_bag = tokens.len() >= 5;
        let is_weak_nl_verb = |t: &str| -> bool {
            is_nl_bag && t.eq_ignore_ascii_case("handle") && t.bytes().all(|b| b.is_ascii_lowercase())
        };

        let is_in_scope = |nid: NodeId| {
            scope.is_none_or(|bm| bm.contains(nid.raw()))
                && self.get_node(nid).is_some_and(|r| {
                    scope_files.is_none_or(|sf| sf.contains(&r.file_id))
                        && exclude_files.is_none_or(|ef| !ef.contains(&r.file_id))
                        && (include_tests
                            || ((r.flags & NODE_FLAG_TEST) == 0
                                && !self.files.get(&r.file_id).is_some_and(|f| f.is_test)))
                })
        };

        for (tok_idx, &tok) in tokens.iter().enumerate() {
            if is_weak_nl_verb(tok) {
                continue;
            }
            let lower = tok.to_ascii_lowercase();
            let words = split_identifier_words_ordered(tok);
            let snake = words.join("_");
            let compact = words.concat();
            let file_like = is_file_like_token(tok);

            let mut tok_best: HashMap<NodeId, (i32, &'static str)> = HashMap::new();
            let is_demoted_proj_tok = non_proj_count >= 2 && is_pure_proj_tok(tok);
            let exact_pts = if is_demoted_proj_tok { 45 } else { 120 };
            let stem_sing_pts = if is_demoted_proj_tok { 40 } else { 105 };
            let stem_pts = if is_demoted_proj_tok { 38 } else { 100 };
            let cross_pts = if is_demoted_proj_tok { 35 } else { 90 };

            // 1. Exact symbol name match (+120, moderated to +45 for pure repo-name tokens on
            // conceptual multi-topic queries so the repo class doesn't drown the topic class).
            for nid in self.lookup_exact_only(&lower) {
                record_tok(&mut tok_best, nid, exact_pts, "exact");
            }
            // 1b. Morphological singular / stem exact match (`layers` -> `layer`, `routes` -> `route`,
            // `dialogs` -> `dialog`, `extraction` -> `extract`)
            let tok_singular = crate::rank_signals::depluralize(&lower);
            let tok_stem = light_stem(&lower);
            if !file_like && !is_identifier_shaped_token(tok) {
                if let Some(ref sing) = tok_singular {
                    for nid in self.lookup_exact_only(sing) {
                        record_tok(&mut tok_best, nid, stem_sing_pts, "stem-exact");
                    }
                }
                if tok_stem.len() >= 3
                    && tok_stem != lower
                    && tok_singular.as_deref() != Some(tok_stem.as_str())
                {
                    for nid in self.lookup_exact_only(&tok_stem) {
                        record_tok(&mut tok_best, nid, stem_pts, "stem-exact");
                    }
                }
            }

            // 2. Exact qualified `Class.method` or `Mod::sym` direct match (+115)
            if (tok.contains('.') || tok.contains("::")) && !file_like {
                for nid in self.lookup_symbol_nodes(tok) {
                    record_tok(&mut tok_best, nid, 115, "qualified");
                }
                // Also match qualified suffix when only the leaf method name is in exact FST.
                if let Some((owner_raw, leaf_raw)) =
                    tok.rsplit_once('.').or_else(|| tok.rsplit_once("::"))
                {
                    let owner_low = owner_raw.to_ascii_lowercase();
                    let leaf_low = leaf_raw.to_ascii_lowercase();
                    if !owner_low.is_empty() && !leaf_low.is_empty() {
                        for nid in self.lookup_exact_only(&leaf_low) {
                            if let Some(rec) = self.get_node(nid) {
                                let q = rec.qualified_name.to_ascii_lowercase();
                                if q.contains(&format!("{owner_low}.{leaf_low}"))
                                    || q.contains(&format!("{owner_low}::{leaf_low}"))
                                {
                                    record_tok(&mut tok_best, nid, 115, "qualified");
                                }
                            }
                        }
                    }
                }
            }

            // 3. Cross-case (`camelCase <-> snake_case`, kebab-case) exact match (+90)
            for variant in [&snake, &compact] {
                if !variant.is_empty() && variant != &lower {
                    for nid in self.lookup_exact_only(variant) {
                        record_tok(&mut tok_best, nid, cross_pts, "cross-case");
                    }
                }
            }
            // 3b. Compound kebab/snake project-prefixed token (`<repo>-<subcommand>`): if any
            // sub-word names the repo/project, also look up the non-project sub-word(s) so a
            // CLI binary name like `mytool-connect` still finds `connect` / `cmd_connect.go`.
            let has_proj_subword =
                words.len() >= 2 && (is_proj_tok(tok) || words.iter().any(|w| is_proj_tok(w)));
            if has_proj_subword && !file_like {
                for w in &words {
                    if w.len() >= 3 && !is_proj_tok(w) {
                        for nid in self.lookup_exact_only(w) {
                            record_tok(&mut tok_best, nid, 95, "compound-subword");
                        }
                    }
                }
            }

            // 4. Route path token (`/api/v1/users`) match (+110)
            if tok.starts_with('/') && tok.len() >= 2 {
                let route_nids = self.route_node_ids();
                for nid in route_nids {
                    if let Some(rec) = self.get_node(nid) {
                        let n = rec.name.to_ascii_lowercase();
                        let q = rec.qualified_name.to_ascii_lowercase();
                        if n.contains(&lower) || q.contains(&lower) {
                            record_tok(&mut tok_best, nid, 110, "route");
                        }
                    }
                }
            }

            // 5. Filename / path token matching & seeding (+65)
            if file_like {
                let matched_fids = self.match_files_for_token(&lower);
                if !matched_fids.is_empty() {
                    let fid_set: HashSet<FileId> = matched_fids.iter().copied().collect();
                    // Seed top definition symbols in matched files so filename-only or
                    // filename+unindexed-word bags always surface that file's definitions!
                    let mut seeded = 0usize;
                    for &fid in matched_fids.iter().take(6) {
                        for nid in self.nodes_in_file_fast(fid, 24) {
                            if let Some(rec) = self.get_node(nid) {
                                if !matches!(
                                    rec.kind,
                                    NodeKind::File
                                        | NodeKind::Import
                                        | NodeKind::Export
                                        | NodeKind::Parameter
                                ) {
                                    record_tok(&mut tok_best, nid, 65, "file-token");
                                    seeded += 1;
                                    if seeded >= 32 {
                                        break;
                                    }
                                }
                            }
                        }
                        if seeded >= 32 {
                            break;
                        }
                    }
                    file_token_matches.push((tok_idx, tok, fid_set));
                }
            }

            // 6. Prefix / segment FST match (+55)
            if words.len() <= 1 {
                for nid in self.lookup_segment_only(&lower).into_iter().take(300) {
                    record_tok(&mut tok_best, nid, 55, "segment");
                }
                if !file_like && !is_identifier_shaped_token(tok) {
                    if let Some(ref sing) = tok_singular {
                        for nid in self.lookup_segment_only(sing).into_iter().take(250) {
                            record_tok(&mut tok_best, nid, 50, "stem-segment");
                        }
                    }
                    if tok_stem.len() >= 3
                        && tok_stem != lower
                        && tok_singular.as_deref() != Some(tok_stem.as_str())
                    {
                        for nid in self.lookup_segment_only(&tok_stem).into_iter().take(250) {
                            record_tok(&mut tok_best, nid, 48, "stem-segment");
                        }
                    }
                }
            } else {
                for variant in [&lower, &compact] {
                    if !variant.is_empty() {
                        for nid in self.lookup_segment_only(variant).into_iter().take(200) {
                            record_tok(&mut tok_best, nid, 55, "segment");
                        }
                    }
                }
                // Sub-word segment intersection for compound identifiers (`is_bot`, `duration_seconds`,
                // `rate-limiter`): matches symbols containing ALL constituent segments!
                let mut seg_sets: Vec<HashSet<NodeId>> = words
                    .iter()
                    .filter(|w| w.len() >= 2)
                    .map(|w| {
                        self.lookup_segment_only(w)
                            .into_iter()
                            .take(1500)
                            .collect::<HashSet<NodeId>>()
                    })
                    .filter(|s| !s.is_empty())
                    .collect();
                if seg_sets.len() >= 2 {
                    seg_sets.sort_by_key(HashSet::len);
                    let mut inter = seg_sets.remove(0);
                    for next in seg_sets {
                        inter.retain(|nid| next.contains(nid));
                        if inter.is_empty() {
                            break;
                        }
                    }
                    for nid in inter.into_iter().take(120) {
                        record_tok(&mut tok_best, nid, 55, "segment-all");
                    }
                }
                // Fallback to long specific sub-words (`len >= 4`) if nothing matched yet.
                if tok_best.is_empty() && !file_like {
                    for w in &words {
                        if w.len() >= 4 {
                            for nid in self.lookup_segment_only(w).into_iter().take(60) {
                                record_tok(&mut tok_best, nid, 35, "subword");
                            }
                        }
                    }
                }
            }

            // 6b. Ronin glued-lowercase identifier splitting (`authmiddleware -> auth, middleware`,
            // `getuserbyid -> get, user, by, id`) when exact/segment lookup did not already find
            // a strong exact symbol.
            if !file_like
                && words.len() == 1
                && lower.len() >= 6
                && lower.bytes().all(|b| b.is_ascii_lowercase())
                && !tok_best.values().any(|&(pts, _)| pts >= 90)
            {
                let ronin_parts = self.ronin_vocab().split(&lower);
                if ronin_parts.len() >= 2 {
                    let r_snake = ronin_parts.join("_");
                    let r_compact = ronin_parts.concat();
                    for variant in [&r_snake, &r_compact] {
                        for nid in self.lookup_exact_only(variant) {
                            record_tok(&mut tok_best, nid, 95, "ronin-exact");
                        }
                    }
                    let mut seg_sets: Vec<HashSet<NodeId>> = ronin_parts
                        .iter()
                        .filter(|w| w.len() >= 2)
                        .map(|w| {
                            self.lookup_segment_only(w)
                                .into_iter()
                                .take(1000)
                                .collect::<HashSet<NodeId>>()
                        })
                        .filter(|s| !s.is_empty())
                        .collect();
                    if seg_sets.len() >= 2 {
                        seg_sets.sort_by_key(HashSet::len);
                        let mut inter = seg_sets.remove(0);
                        for next in seg_sets {
                            inter.retain(|nid| next.contains(nid));
                            if inter.is_empty() {
                                break;
                            }
                        }
                        for nid in inter.into_iter().take(60) {
                            record_tok(&mut tok_best, nid, 65, "ronin-split");
                        }
                    }
                }
            }

            // 7. SQLite `nodes_fts` + `object_members_fts` (D1) / delta_nodes + Legacy substring (+35)
            match &self.backend {
                EngineBackend::D1(d1) => {
                    let mut fts_terms = Vec::new();
                    // One identifier that names a symbol: the lexicon has the answer, and the edges
                    // give its users. A text search only adds symbols that mention the name.
                    let names_one_symbol = tokens.len() == 1
                        && is_identifier_shaped_token(tok)
                        && tok_best.iter().any(|(&nid, &(_, tag))| {
                            matches!(tag, "exact" | "qualified") && is_in_scope(nid)
                        });
                    let primary_fts =
                        if names_one_symbol { String::new() } else { sanitize_fts_query(tok) };
                    if !primary_fts.is_empty() {
                        fts_terms.push(primary_fts);
                    }
                    for variant in [&snake, &compact] {
                        if !names_one_symbol && !variant.is_empty() && variant != &lower {
                            let vq = sanitize_fts_query(variant);
                            if !vq.is_empty() && !fts_terms.contains(&vq) {
                                fts_terms.push(vq);
                            }
                        }
                    }
                    for fts_q in &fts_terms {
                        if let Ok(fts_nids) = d1.db.search_nodes_fts(fts_q, 60) {
                            for (rank_idx, nid) in fts_nids.into_iter().enumerate() {
                                if d1.stacked.contains_node(nid) {
                                    let pts = 35i32.saturating_sub(rank_idx as i32 / 5);
                                    record_tok(&mut tok_best, nid, pts, "nodes_fts");
                                }
                            }
                        }
                        if let Ok(mut stmt) = d1.db.conn().prepare(
                            "SELECT rowid FROM object_members_fts WHERE object_members_fts MATCH ?1 LIMIT 30",
                        ) {
                            if let Ok(rows) = stmt.query_map([fts_q], |r| r.get::<_, i64>(0)) {
                                for raw in rows.flatten() {
                                    let nid = NodeId(raw as u32);
                                    if d1.stacked.contains_node(nid) {
                                        record_tok(&mut tok_best, nid, 32, "object_member");
                                    }
                                }
                            }
                        }
                    }
                    // Worktree overlay nodes (Bit-31) are not in main's read-only SQLite
                    // `nodes_fts`: apply the same `!names_one_symbol` gate and check `name`,
                    // `qualified_name`, and overlay `signature` so overlay `Import` and symbol
                    // rows match a fresh index.
                    if !d1.has_overlay_db && !names_one_symbol && !lower.is_empty() {
                        let fts_word_match = |haystack: &str, needle: &str| -> bool {
                            !needle.is_empty()
                                && haystack
                                    .split(|c: char| !c.is_alphanumeric())
                                    .any(|w| w == needle)
                        };
                        for rec in &d1.delta_nodes {
                            if !rec.nid.is_overlay() || !d1.stacked.contains_node(rec.nid) {
                                continue;
                            }
                            let n_low = rec.name.to_ascii_lowercase();
                            let q_low = rec.qualified_name.to_ascii_lowercase();
                            let mut hit = fts_word_match(&n_low, &lower)
                                || fts_word_match(&q_low, &lower)
                                || (!snake.is_empty()
                                    && (fts_word_match(&n_low, &snake)
                                        || fts_word_match(&q_low, &snake)))
                                || (!compact.is_empty()
                                    && (fts_word_match(&n_low, &compact)
                                        || fts_word_match(&q_low, &compact)));
                            if !hit
                                && let Some(sig) =
                                    self.get_node_detail(rec.nid).and_then(|m| m.signature)
                            {
                                let s_low = sig.to_ascii_lowercase();
                                hit = fts_word_match(&s_low, &lower)
                                    || (!snake.is_empty() && fts_word_match(&s_low, &snake));
                            }
                            if hit {
                                record_tok(&mut tok_best, rec.nid, 35, "overlay-substr");
                            }
                        }
                    }
                }
                EngineBackend::Legacy(leg) => {
                    if tok_best.len() < 8 && lower.len() >= 3 {
                        let mut added = 0usize;
                        let mut seen_sub: HashSet<NodeId> = HashSet::new();
                        // Indexed path: `nodes_fts` prefix query + `idx_nodes_lower_name` range seek.
                        let mut terms: Vec<&str> = vec![lower.as_str()];
                        for variant in [&snake, &compact] {
                            if !variant.is_empty() && variant != &lower {
                                terms.push(variant.as_str());
                            }
                        }
                        let mut fts_ids = Vec::new();
                        for t in &terms {
                            let fq = sanitize_fts_query(t);
                            if !fq.is_empty() {
                                fts_ids.extend(
                                    leg.store
                                        .fts_rowids(&format!("{{name qualified_name}}: {fq}*"), 60)
                                        .unwrap_or_default(),
                                );
                            }
                        }
                        fts_ids.sort_unstable();
                        fts_ids.dedup();
                        if !fts_ids.is_empty() {
                            let rows = leg.store.nodes_by_rowids(&fts_ids).unwrap_or_default();
                            for nid in self.legacy_cache_rows(leg, rows) {
                                if seen_sub.insert(nid) {
                                    record_tok(&mut tok_best, nid, 35, "legacy-substr");
                                    added += 1;
                                    if added >= 60 {
                                        break;
                                    }
                                }
                            }
                        }
                        if added < 60 {
                            for t in &terms {
                                let rows = leg
                                    .store
                                    .nodes_by_lower_name_prefix(t, 60 - added)
                                    .unwrap_or_default();
                                for nid in self.legacy_cache_rows(leg, rows) {
                                    if seen_sub.insert(nid) {
                                        record_tok(&mut tok_best, nid, 35, "legacy-substr");
                                        added += 1;
                                        if added >= 60 {
                                            break;
                                        }
                                    }
                                }
                                if added >= 60 {
                                    break;
                                }
                            }
                        }
                        // Exact `LIKE` fallback only on small DBs (or DBs without `nodes_fts`).
                        if added < 60 && leg.store.prefers_exact_scan() {
                            let exclude: Vec<u32> = seen_sub.iter().map(|n| n.raw()).collect();
                            let rows = leg
                                .store
                                .nodes_containing(
                                    &[lower.as_str(), snake.as_str(), compact.as_str()],
                                    &[lower.as_str()],
                                    &exclude,
                                    60 - added,
                                )
                                .unwrap_or_default();
                            for nid in self.legacy_cache_rows(leg, rows) {
                                if seen_sub.insert(nid) {
                                    record_tok(&mut tok_best, nid, 35, "legacy-substr");
                                }
                            }
                        }
                    }
                }
            }

            let has_scoped_direct_hit = tok_best.iter().any(|(&nid, &(pts, _))| {
                pts >= 55
                    && scope.is_none_or(|bm| bm.contains(nid.raw()))
                    && self.get_node(nid).is_some_and(|r| {
                        scope_files.is_none_or(|sf| sf.contains(&r.file_id))
                            && exclude_files.is_none_or(|ef| !ef.contains(&r.file_id))
                            && (!hard_exclude_tests
                                || ((r.flags & NODE_FLAG_TEST) == 0
                                    && !self.files.get(&r.file_id).is_some_and(|f| f.is_test)))
                    })
            });
            if has_scoped_direct_hit {
                direct_hit_tokens.insert(tok_idx);
            }
            if tok_best.is_empty() || (!has_scoped_direct_hit && is_identifier_shaped_token(tok)) {
                unmatched_tokens.push(tok);
            }

            let scoped_df = tok_best
                .keys()
                .filter(|&&nid| is_in_scope(nid))
                .count();
            tok_candidate_df[tok_idx] = scoped_df;

            for (nid, (pts, tag)) in tok_best {
                let acc = cand_map.entry(nid).or_default();
                acc.base_score += pts;
                acc.matched_tokens.push((tok_idx, pts));
                if !(non_proj_count >= 2 && is_pure_proj_tok(tok))
                    && matches!(
                        tag,
                        "exact"
                            | "stem-exact"
                            | "qualified"
                            | "cross-case"
                            | "compound-subword"
                            | "segment"
                            | "segment-all"
                            | "stem-segment"
                    )
                {
                    acc.symbol_matched_tokens.insert(tok_idx);
                }
                acc.reasons.push(format!("{tag}:{tok}"));
            }
        }

        // P3-1a: adjacent-token phrase compounds. `create logger` names `create_logger` /
        // `createLogger`, so the compound identifier gets full credit for every word it covers.
        if tokens.len() >= 2 {
            for n in [3usize, 2] {
                if tokens.len() < n {
                    continue;
                }
                for start in 0..=(tokens.len() - n) {
                    let window = &tokens[start..start + n];
                    if window
                        .iter()
                        .any(|t| is_file_like_token(t) || t.starts_with('/') || t.contains('.'))
                    {
                        continue;
                    }
                    let words: Vec<String> = window
                        .iter()
                        .flat_map(|t| split_identifier_words_ordered(t))
                        .collect();
                    if words.len() < 2 {
                        continue;
                    }
                    let snake = words.join("_");
                    let compact = words.concat();
                    let mut hits = self.lookup_exact_only(&snake);
                    hits.extend(self.lookup_exact_only(&compact));
                    hits.sort_unstable();
                    hits.dedup();
                    for nid in hits.into_iter().take(40) {
                        let acc = cand_map.entry(nid).or_default();
                        for ti in start..start + n {
                            acc.credit(ti, 110);
                            acc.symbol_matched_tokens.insert(ti);
                        }
                        acc.reasons.push(format!("phrase:{snake}"));
                    }
                }
            }
        }

        // P3-1b: path terms. A query word that names a file (`server` -> `mcp/server.go`,
        // `routes` -> `routing.py`) or a directory credits that file's symbols. Words that
        // match more than a fifth of all files (or match the project name itself when other
        // terms exist) carry no discriminating path information and are skipped; for compound
        // project-prefixed tokens (`<repo>-<subcommand>`), keep any non-project sub-word.
        let path_tok: Vec<Vec<(String, String)>> = tokens
            .iter()
            .map(|t| {
                if is_file_like_token(t)
                    || t.starts_with('/')
                    || t.len() < 2
                    || (t.len() == 2
                        && (crate::selector::is_nl_stopword(t)
                            || !t.bytes().all(|b| b.is_ascii_alphanumeric())))
                {
                    return Vec::new();
                }
                let words = split_identifier_words_ordered(t);
                let has_proj_part =
                    non_proj_count >= 1 && (is_proj_tok(t) || (words.len() >= 2 && words.iter().any(|w| is_proj_tok(w))));
                if has_proj_part {
                    if words.len() >= 2 {
                        return words
                            .into_iter()
                            .filter(|w| w.len() >= 3 && !is_proj_tok(w))
                            .map(|w| {
                                let st = light_stem(&w);
                                (w, st)
                            })
                            .collect();
                    }
                    return Vec::new();
                }
                let low = t.to_ascii_lowercase();
                let stem = light_stem(&low);
                vec![(low, stem)]
            })
            .collect();
        let mut path_hits: HashMap<FileId, Vec<(usize, PathMatch)>> = HashMap::new();
        let mut path_terms_cache: HashMap<FileId, PathTerms> = HashMap::new();
        let mut path_df = vec![0usize; tokens.len()];
        let scoped_total = scope_files.map_or(self.files.len(), HashSet::len);
        if path_tok.iter().any(|v| !v.is_empty()) {
            for (&fid, fe) in &self.files {
                if scope_files.is_some_and(|sf| !sf.contains(&fid))
                    || exclude_files.is_some_and(|ef| ef.contains(&fid))
                {
                    continue;
                }
                if !include_tests && fe.is_test {
                    continue;
                }
                let pt = PathTerms::new(&fe.path);
                let mut v = Vec::new();
                for (ti, variants) in path_tok.iter().enumerate() {
                    let mut best_m: Option<PathMatch> = None;
                    for (raw, stem) in variants {
                        if let Some(m) = pt.match_word(raw, stem) {
                            best_m = Some(best_m.map_or(m, |prev| prev.max(m)));
                        }
                    }
                    if let Some(m) = best_m {
                        v.push((ti, m));
                        path_df[ti] += 1;
                    }
                }
                if !v.is_empty() {
                    path_hits.insert(fid, v);
                    path_terms_cache.insert(fid, pt);
                }
            }
            let max_df = (scoped_total / 5).max(8);
            path_hits.retain(|_, v| {
                v.retain(|(ti, _)| path_df[*ti] <= max_df);
                !v.is_empty()
            });

            // Seed the principal definitions of the best-matching files (weighted by token IDF).
            let path_idf = |ti: usize| -> f64 {
                let d = path_df[ti].max(1) as f64;
                let n = (scoped_total.max(10)) as f64;
                (0.85 + 0.35 * ((n + 1.0) / (d + 1.0)).ln()).clamp(0.8, 1.75)
            };
            let mut file_rank: Vec<(i32, usize, FileId)> = path_hits
                .iter()
                .filter(|(_, v)| {
                    v.len() >= 2 || v.iter().any(|(_, m)| *m >= PathMatch::ImmediateDir)
                })
                .map(|(&fid, v)| {
                    let pts: i32 = v
                        .iter()
                        .map(|&(ti, m)| (f64::from(path_match_points(m)) * path_idf(ti)).round() as i32)
                        .sum();
                    (pts, v.len(), fid)
                })
                .collect();
            file_rank.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
            for &(_, _, fid) in file_rank.iter().take(12) {
                let stem_raw = path_terms_cache
                    .get(&fid)
                    .map(|p| p.stem_raw.clone())
                    .unwrap_or_default();
                let mut principals: Vec<(bool, bool, u32, NodeId)> = Vec::new();
                for nid in self.nodes_in_file_fast(fid, 400) {
                    let Some(rec) = self.get_node(nid) else {
                        continue;
                    };
                    let head = is_module_head(&rec.name, &rec.qualified_name, &stem_raw);
                    let principal = head
                        || ((is_definition_kind(rec.kind)
                            || matches!(rec.kind, NodeKind::Constant | NodeKind::Variable))
                            && (rec.qualified_name == rec.name
                                || !(rec.qualified_name.contains('.')
                                    || rec.qualified_name.contains("::"))));
                    if !principal
                        || matches!(rec.kind, NodeKind::Import | NodeKind::Export | NodeKind::Parameter | NodeKind::File)
                    {
                        continue;
                    }
                    principals.push((!head, !is_container_kind(rec.kind), rec.start_line, nid));
                }
                // Module heads first, then container types/traits, then definitions in source order.
                principals.sort_unstable();
                for (_, _, _, nid) in principals.into_iter().take(12) {
                    cand_map.entry(nid).or_default();
                }
            }
        }

        // P3-1c: Signal B (multi-term stemmed `nodes_fts` BM25) + Signal C (`file_content_fts`
        // BM25 over comments, string literals, and source bodies).
        let mut content_words: Vec<String> = Vec::new();
        for &t in tokens {
            if is_file_like_token(t) || t.starts_with('/') {
                continue;
            }
            let words = split_identifier_words_ordered(t);
            let has_proj_part = non_proj_count > 0
                && (is_proj_tok(t) || (words.len() >= 2 && words.iter().any(|w| is_proj_tok(w))));
            if has_proj_part {
                if words.len() >= 2 {
                    for w in words {
                        if w.len() >= 3 && !is_proj_tok(&w) {
                            content_words.push(w);
                        }
                    }
                }
                continue;
            }
            content_words.push(t.to_string());
        }
        let query_stems: Vec<(usize, Vec<String>)> = tokens
            .iter()
            .enumerate()
            .map(|(ti, t)| {
                let words = split_identifier_words_ordered(t);
                let has_proj_part = non_proj_count > 0
                    && (is_proj_tok(t)
                        || (words.len() >= 2 && words.iter().any(|w| is_proj_tok(w))));
                let st: Vec<String> = if has_proj_part {
                    if words.len() >= 2 {
                        words
                            .iter()
                            .filter(|w| w.len() >= 3 && !is_proj_tok(w))
                            .map(|w| light_stem(w))
                            .collect()
                    } else {
                        Vec::new()
                    }
                } else {
                    words
                        .iter()
                        .filter(|w| w.len() >= 3)
                        .map(|w| light_stem(w))
                        .collect()
                };
                (ti, st)
            })
            .filter(|(_, st)| !st.is_empty())
            .collect();
        let all_query_stems: HashSet<String> = query_stems
            .iter()
            .flat_map(|(_, st)| st.iter().cloned())
            .collect();

        // Plain query words that can name one word of a compound identifier. Identifier-shaped
        // tokens have their own exact-match scoring, and framing words name nothing in code.
        let compound_query_words: Vec<(usize, String)> = if tokens.len() >= 3 {
            query_stems
                .iter()
                .filter(|(ti, st)| {
                    st.len() == 1
                        && !is_identifier_shaped_token(tokens[*ti])
                        && !NL_FRAMING_WORDS
                            .contains(&tokens[*ti].to_ascii_lowercase().as_str())
                })
                .map(|(ti, st)| (*ti, st[0].clone()))
                .collect()
        } else {
            Vec::new()
        };

        let mut file_prior: HashMap<FileId, i32> = HashMap::new();
        if content_words.len() >= 2 {
            if let Some(fq) = fts_or_query(&content_words) {
                // Signal B: multi-term stemmed `nodes_fts` BM25 (finds morphological variants
                // like `dependency` -> `get_dependant` / `solve_dependencies`, `security` ->
                // `OAuth2PasswordBearer`, `configuration` -> `from_envvar` / `from_file`).
                let mut fts_kept = 0usize;
                for nid in self.nodes_fts_bm25_scoped(&fq, scope_prefix, 120) {
                    let Some(rec) = self.get_node(nid) else {
                        continue;
                    };
                    if scope_files.is_some_and(|sf| !sf.contains(&rec.file_id))
                        || exclude_files.is_some_and(|ef| ef.contains(&rec.file_id))
                    {
                        continue;
                    }
                    let fe = self.files.get(&rec.file_id);
                    if (!include_tests
                        && ((rec.flags & NODE_FLAG_TEST) != 0
                            || fe.is_some_and(|f| f.is_test)
                            || is_inline_test_symbol(&rec.qualified_name)))
                        || (!wants_non_core
                            && fe.is_some_and(|f| path_is_non_core(&f.path)))
                    {
                        continue;
                    }
                    let rank_pts = (22.0 / (1.0 + (fts_kept as f64) / 8.0)).round() as i32;
                    fts_kept += 1;
                    let acc = cand_map.entry(nid).or_default();
                    acc.base_score += rank_pts;
                    let name_stems: Vec<String> = split_identifier_words_ordered(&rec.name)
                        .iter()
                        .chain(split_identifier_words_ordered(&rec.qualified_name).iter())
                        .map(|w| light_stem(w))
                        .collect();
                    for (ti, tstems) in &query_stems {
                        if tstems.iter().all(|s| name_stems.contains(s)) {
                            acc.credit(*ti, 36);
                        }
                    }
                    acc.reasons.push("nodes-bm25".to_string());
                    if fts_kept >= 60 {
                        break;
                    }
                }

                // Signal C: `file_content_fts` BM25 over source bodies.
                let fts_file_limit = if scope_files.is_some() || exclude_files.is_some() {
                    200
                } else {
                    60
                };
                let ranked_files: Vec<FileId> = self
                    .file_content_bm25(&fq, fts_file_limit)
                    .into_iter()
                    .map(|(fid, _)| fid)
                    .filter(|fid| {
                        let fe = self.files.get(fid);
                        scope_files.is_none_or(|sf| sf.contains(fid))
                            && exclude_files.is_none_or(|ef| !ef.contains(fid))
                            && (include_tests || !fe.is_some_and(|f| f.is_test))
                            && (wants_non_core || !fe.is_some_and(|f| path_is_non_core(&f.path)))
                    })
                    .take(40)
                    .collect();
                for (rank, &fid) in ranked_files.iter().enumerate() {
                    let top_weight = if !unmatched_tokens.is_empty() { 48 } else { 38 };
                    file_prior.insert(fid, top_weight - (rank as i32 * top_weight / 40));
                }
                for (rank_idx, &fid) in ranked_files.iter().take(8).enumerate() {
                    let allow_topfile_seed = rank_idx < 3
                        || (rank_idx < 6
                            && path_hits
                                .get(&fid)
                                .is_some_and(|v| v.iter().any(|(_, m)| *m >= PathMatch::BasenameWord)));
                    let mut seeded = 0usize;
                    let mut top_defs: Vec<(bool, u32, String, NodeId)> = Vec::new();
                    for nid in self.nodes_in_file_fast(fid, 400) {
                        let Some(rec) = self.get_node(nid) else {
                            continue;
                        };
                        if !(is_definition_kind(rec.kind)
                            || (allow_topfile_seed && rec.kind == NodeKind::Constant))
                            || (!include_tests && is_inline_test_symbol(&rec.qualified_name))
                        {
                            continue;
                        }
                        let name_stems: Vec<String> = split_identifier_words_ordered(&rec.name)
                            .iter()
                            .map(|w| light_stem(w))
                            .collect();
                        let overlap = all_query_stems
                            .iter()
                            .filter(|s| name_stems.contains(s))
                            .count();
                        if overlap > 0 {
                            let acc = cand_map.entry(nid).or_default();
                            for (ti, tstems) in &query_stems {
                                if tstems.iter().all(|s| name_stems.contains(s)) {
                                    acc.credit(*ti, 35);
                                }
                            }
                            acc.reasons.push("body-bm25".to_string());
                            seeded += 1;
                            if seeded >= 8 {
                                break;
                            }
                        } else if allow_topfile_seed
                            && !matches!(rec.kind, NodeKind::Route)
                            && !rec.name.starts_with('_')
                        {
                            let exp = (rec.flags & NODE_FLAG_EXPORTED) != 0;
                            top_defs.push((!exp, rec.start_line, rec.qualified_name.clone(), nid));
                        }
                    }
                    // For top body-BM25 files where concepts live in comments/bodies,
                    // also seed up to 4 principal definitions so key symbols surface.
                    if allow_topfile_seed && seeded < 4 && !top_defs.is_empty() {
                        top_defs.sort();
                        for (_, _, _, nid) in top_defs.into_iter().take(4) {
                            let acc = cand_map.entry(nid).or_default();
                            acc.base_score += (24 - (rank_idx as i32 * 3)).max(12);
                            acc.reasons.push("body-bm25-topfile".to_string());
                        }
                    }
                }
            }
        }

        // W1.1: Native pre-saturation 2-stage BM25F signal (file Stage 1 + AST symbol Stage 2).
        // Skip when a single-token query already directly matched an exact symbol in the lexicon.
        let single_exact_hit = tokens.len() == 1
            && direct_hit_tokens.contains(&0)
            && !cand_map.is_empty();
        let mut bm25f_pq_terms: Vec<String> = Vec::new();
        let mut bm25f_matched_terms: BTreeSet<String> = BTreeSet::new();
        if !single_exact_hit && !raw_query.trim().is_empty() {
            let mut bm25f_seed_files: BTreeSet<FileId> = BTreeSet::new();
            for &nid in cand_map.keys() {
                if let Some(rec) = self.get_node(nid) {
                    bm25f_seed_files.insert(rec.file_id);
                }
            }
            for &fid in path_hits.keys() {
                bm25f_seed_files.insert(fid);
            }
            for (_, _, fids) in &file_token_matches {
                for &fid in fids {
                    bm25f_seed_files.insert(fid);
                }
            }
            let (s1_files, s2_syms, pq) = self.bm25f_two_stage_rank(
                raw_query,
                &bm25f_seed_files,
                include_tests,
                include_gen,
                scope_files,
                exclude_files,
                20,
            );
            bm25f_pq_terms = pq.all_sorted_terms.clone();
            if let Some(top_f) = s1_files.first().map(|s| s.score).filter(|&v| v > 0.0) {
                for hit in &s1_files {
                    let norm = (hit.score / top_f).clamp(0.0, 1.0);
                    let bonus = (norm * 22.0).round() as i32;
                    file_prior
                        .entry(hit.file_id)
                        .and_modify(|v| *v = (*v).max(bonus))
                        .or_insert(bonus);
                }
            }
            if let Some(top_s) = s2_syms.first().map(|s| s.score).filter(|&v| v > 0.0) {
                for hit in s2_syms.iter().take(24) {
                    if scope.is_some_and(|bm| !bm.contains(hit.node_id.raw())) {
                        continue;
                    }
                    let norm = (hit.score / top_s).clamp(0.0, 1.0);
                    let pts = (norm * 36.0).round() as i32;
                    if pts <= 0 {
                        continue;
                    }
                    let acc = cand_map.entry(hit.node_id).or_default();
                    acc.base_score += pts;
                    acc.reasons.push("bm25f-s2".to_string());
                }
            }
            if !s1_files.is_empty() || !s2_syms.is_empty() {
                let df_map = self.query_terms_df_sorted(&bm25f_pq_terms);
                for t in &bm25f_pq_terms {
                    if df_map.get(t).copied().unwrap_or(0) > 0 {
                        bm25f_matched_terms.insert(t.clone());
                    }
                }
            }
        }

        // Path credit on every candidate (strongest credit per token wins, scaled by token IDF).
        if !path_hits.is_empty() {
            let path_idf = |ti: usize| -> f64 {
                let d = path_df[ti].max(1) as f64;
                let n = (scoped_total.max(10)) as f64;
                (0.85 + 0.35 * ((n + 1.0) / (d + 1.0)).ln()).clamp(0.8, 1.75)
            };
            for (&nid, acc) in &mut cand_map {
                let Some(rec) = self.get_node(nid) else {
                    continue;
                };
                if let Some(v) = path_hits.get(&rec.file_id) {
                    for &(ti, m) in v {
                        let pts = (f64::from(path_match_points(m)) * path_idf(ti)).round() as i32;
                        if acc.credit(ti, pts) {
                            acc.reasons.push(format!("path:{}", tokens[ti]));
                        }
                    }
                }
            }
        }

        // Apply filename/path token boost (+65) to every candidate located inside a matched file!
        if !file_token_matches.is_empty() {
            for (tok_idx, tok, matched_fids) in &file_token_matches {
                for (&nid, acc) in &mut cand_map {
                    if let Some(rec) = self.get_node(nid)
                        && matched_fids.contains(&rec.file_id)
                        && !acc.matched_tokens.iter().any(|&(ti, _)| ti == *tok_idx)
                    {
                        acc.base_score += 65;
                        acc.matched_tokens.push((*tok_idx, 65));
                        acc.reasons.push(format!("file-boost:{tok}"));
                    }
                }
            }
        }

        // 8. Literal / `file_content_fts` -> enclosing-function Tier-1 boost (when nothing
        // matched, an ALL_CAPS error/protocol constant appears, a qualified member token like
        // `res.format` missed symbol extraction, or a rare/unmatched token like `jsonrpc` needs
        // content search). Maps matching lines back to their enclosing function/method/const!
        let scoped_cand_count = match scope_files {
            Some(sf) => cand_map
                .keys()
                .filter(|&&nid| self.get_node(nid).is_some_and(|r| sf.contains(&r.file_id)))
                .count(),
            None => cand_map.len(),
        };
        let is_upper_snake_tok = |t: &str| -> bool {
            t.len() >= 4
                && t.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        };
        let is_qualified_unmatched = |ti: usize, t: &str| -> bool {
            !direct_hit_tokens.contains(&ti)
                && !is_file_like_token(t)
                && (t.contains('.') || t.contains("::"))
                && t.len() >= 4
        };
        let path_matched_toks: HashSet<usize> = path_hits
            .values()
            .flat_map(|v| v.iter().map(|&(ti, _)| ti))
            .chain(file_token_matches.iter().map(|(ti, _, _)| *ti))
            .collect();
        let wants_literal_search = scoped_cand_count == 0
            || (scope_files.is_some() && scoped_cand_count < 4)
            || !unmatched_tokens.is_empty()
            || tokens
                .iter()
                .enumerate()
                .any(|(ti, t)| is_upper_snake_tok(t) || is_qualified_unmatched(ti, t));
        if wants_literal_search {
            let mut lit_queries: Vec<(Option<usize>, String, bool)> = Vec::new();
            for (ti, &t) in tokens.iter().enumerate() {
                if is_upper_snake_tok(t) || is_qualified_unmatched(ti, t) {
                    lit_queries.push((Some(ti), t.to_string(), true));
                }
            }
            for &t in unmatched_tokens.iter().take(4) {
                if !lit_queries.iter().any(|(_, q, _)| q.eq_ignore_ascii_case(t)) {
                    let ti = tokens.iter().position(|tok| tok.eq_ignore_ascii_case(t));
                    // Skip tokens already matched as a filename/directory in `path_hits`
                    // (e.g. `globals` matching `globals.py` in `AppContext globals`) unless
                    // no candidates exist at all.
                    if scoped_cand_count > 0
                        && ti.is_some_and(|i| path_matched_toks.contains(&i))
                    {
                        continue;
                    }
                    let is_rare_code = is_identifier_shaped_token(t);
                    lit_queries.push((ti, t.to_string(), is_rare_code));
                }
            }
            if lit_queries.is_empty() && scoped_cand_count == 0 {
                lit_queries.push((None, tokens.join(" "), false));
            }
            lit_queries.truncate(6);
            let path_hints: Vec<String> = tokens
                .iter()
                .map(|t| t.to_ascii_lowercase())
                .filter(|t| t.len() >= 3 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
                .collect();
            let mut lit_found_queries: HashSet<String> = HashSet::new();
            for (tok_idx_opt, lq, is_high_signal) in lit_queries {
                let lit_hits = if let Some(sf) = scope_files {
                    // Never fall back to scanning all 15K monorepo files outside `sf`!
                    let mut fts_hits: Vec<LiteralHit> = self
                        .file_content_bm25(&sanitize_fts_query(&lq), 60)
                        .into_iter()
                        .filter(|(fid, _)| {
                            sf.contains(fid)
                                && exclude_files.is_none_or(|ef| !ef.contains(fid))
                                && (!hard_exclude_tests
                                    || !self.files.get(fid).is_some_and(|f| f.is_test))
                        })
                        .take(8)
                        .filter_map(|(fid, _)| {
                            let fe = self.files.get(&fid)?;
                            if let Some((ln, snippet, enclosing)) =
                                self.resolve_literal_in_file(fid, &lq)
                            {
                                let nid = enclosing
                                    .as_ref()
                                    .map(|r| r.nid)
                                    .or_else(|| self.file_node_id_for_file(fid));
                                Some(LiteralHit {
                                    file_id: fid,
                                    file_path: fe.path.clone(),
                                    nid,
                                    symbol_name: enclosing.map(|r| r.qualified_name),
                                    line: ln,
                                    snippet,
                                })
                            } else {
                                Some(LiteralHit {
                                    file_id: fid,
                                    file_path: fe.path.clone(),
                                    nid: self.file_node_id_for_file(fid),
                                    symbol_name: None,
                                    line: 1,
                                    snippet: lq.clone(),
                                })
                            }
                        })
                        .collect();
                    if fts_hits.is_empty() {
                        fts_hits = self.search_literals_in_files(
                            &lq,
                            sf,
                            include_tests,
                            &path_hints,
                            8,
                        );
                    }
                    fts_hits
                } else {
                    let mut raw_hits: Vec<LiteralHit> = self
                        .search_literals(&lq, 32)
                        .into_iter()
                        .filter(|h| {
                            exclude_files.is_none_or(|ef| !ef.contains(&h.file_id))
                                && (!hard_exclude_tests
                                    || !self.files.get(&h.file_id).is_some_and(|f| f.is_test))
                        })
                        .collect();
                    // Prefer core production files over test/example files so a real
                    // implementation hit (`lib/response.js:574`) leads before test fixtures.
                    raw_hits.sort_by_key(|h| {
                        let is_t = self.files.get(&h.file_id).is_some_and(|f| f.is_test);
                        let is_nc = !wants_non_core && path_is_non_core(&h.file_path);
                        let is_file_only = h
                            .nid
                            .and_then(|n| self.get_node(n))
                            .is_some_and(|r| r.kind == NodeKind::File);
                        (u8::from(is_t && !include_tests), u8::from(is_nc), u8::from(is_file_only))
                    });
                    raw_hits.truncate(12);
                    // When FTS hits only landed inside excluded/test/example files (or a large
                    // file's body exceeded the FTS prefix), run a bounded scan over in-scope
                    // production files (prioritizing already-matched files) for high-signal tokens.
                    if raw_hits.is_empty() && is_high_signal && self.files.len() <= 2000 {
                        let prod_fids: HashSet<FileId> = self
                            .files
                            .iter()
                            .filter(|(fid, fe)| {
                                exclude_files.is_none_or(|ef| !ef.contains(fid))
                                    && (!hard_exclude_tests || !fe.is_test)
                                    && (wants_non_core || !path_is_non_core(&fe.path))
                            })
                            .map(|(&fid, _)| fid)
                            .collect();
                        let mut boosted_hints = path_hints.clone();
                        for (owner, _) in lq.split_once('.').into_iter().chain(lq.split_once("::")) {
                            let ol = owner.to_ascii_lowercase();
                            if ol.len() >= 2 && !boosted_hints.contains(&ol) {
                                boosted_hints.push(ol);
                            }
                        }
                        raw_hits = self.search_literals_in_files(
                            &lq,
                            &prod_fids,
                            include_tests,
                            &boosted_hints,
                            6,
                        );
                    }
                    raw_hits
                };
                if !lit_hits.is_empty() {
                    lit_found_queries.insert(lq.to_ascii_lowercase());
                }
                for (hit_rank, hit) in lit_hits.into_iter().enumerate() {
                    if hit_rank < 6
                        && let Some(nid) = hit.nid
                    {
                        let is_file_node = self
                            .get_node(nid)
                            .is_some_and(|r| r.kind == NodeKind::File);
                        let rank_decay = (hit_rank as i32) * 8;
                        let boost_pts = if is_high_signal {
                            (115 - rank_decay).max(65)
                        } else {
                            (75 - rank_decay).max(45)
                        };
                        let acc = cand_map.entry(nid).or_default();
                        if let Some(ti) = tok_idx_opt {
                            acc.credit(ti, boost_pts);
                        } else {
                            acc.base_score += boost_pts;
                        }
                        if is_file_node && hit.line > 1 {
                            acc.reasons.push("literal-file-hit".to_string());
                        } else {
                            acc.reasons.push("literal-enclosing".to_string());
                        }
                        if hit.line > 0 && !acc.matched_lines.contains(&hit.line) {
                            acc.matched_lines.push(hit.line);
                        }
                    }
                    literal_hits_out.push(hit);
                }
            }
            // Populate `missing_symbols_out` for concrete identifier-shaped query tokens that
            // matched neither a symbol nor a literal occurrence in the active scope.
            for (ti, &tok) in tokens.iter().enumerate() {
                if !direct_hit_tokens.contains(&ti)
                    && is_identifier_shaped_token(tok)
                    && !is_file_like_token(tok)
                    && !lit_found_queries.contains(&tok.to_ascii_lowercase())
                    && !missing_symbols_out.iter().any(|m| m == tok)
                {
                    missing_symbols_out.push(tok.to_string());
                }
            }
        }

        // Build per-file distinct query token sets for same-file co-occurrence boost.
        let mut file_token_sets: HashMap<FileId, HashSet<usize>> = HashMap::new();
        for (tok_idx, _, fids) in &file_token_matches {
            for &fid in fids {
                file_token_sets.entry(fid).or_default().insert(*tok_idx);
            }
        }
        for (&nid, acc) in &cand_map {
            if let Some(rec) = self.get_node(nid) {
                let set = file_token_sets.entry(rec.file_id).or_default();
                for &(ti, _) in &acc.matched_tokens {
                    set.insert(ti);
                }
            }
        }

        // Build enclosing type map for PascalCase overload bias only when needed.
        let enclosing_types = if !pascal_tokens.is_empty() && tokens.len() >= 2 {
            match &self.backend {
                EngineBackend::D1(_) => self.build_enclosing_type_index(),
                EngineBackend::Legacy(leg) => {
                    let cand_nids: Vec<NodeId> = cand_map
                        .keys()
                        .copied()
                        .filter(|&nid| {
                            scope_files.is_none_or(|sf| {
                                self.get_node(nid).is_some_and(|r| sf.contains(&r.file_id))
                            })
                        })
                        .collect();
                    self.legacy_enclosing_types(leg, &cand_nids)
                }
            }
        } else {
            HashMap::new()
        };

        // Precompute token lowercase + cross-case variants once outside the candidate loop.
        let tok_forms: Vec<(&str, String, String, String)> = tokens
            .iter()
            .map(|&t| {
                let low = t.to_ascii_lowercase();
                let words = split_identifier_words_ordered(t);
                let snake = words.join("_");
                let compact = words.concat();
                (t, low, snake, compact)
            })
            .collect();

        // Score all candidates in pure memory (zero SQLite calls!) using `NodeRecord` + `self.files`.
        struct PreScored {
            nid: NodeId,
            score: i32,
            is_test: bool,
            is_def: bool,
            is_low_signal_kind: bool,
            file_path: String,
            start_line: u32,
            matched_tokens: Vec<(usize, i32)>,
            reasons: Vec<String>,
            matched_lines: Vec<u32>,
            file_id: FileId,
            kind: NodeKind,
            name_low: String,
            owner_low: Option<String>,
            is_head: bool,
            /// Query phrases that this multi-word identifier spells out (`CompoundMatch::phrases`).
            phrases: Vec<usize>,
            /// Part of `score` that the symbol has because the query spells out its name. It says
            /// nothing about the neighbours of the symbol.
            name_bonus: i32,
        }

        let mut pre_scored: Vec<PreScored> = Vec::with_capacity(cand_map.len());
        for (nid, acc) in cand_map {
            if scope.is_some_and(|bm| !bm.contains(nid.raw())) {
                continue;
            }
            let Some(rec) = self.get_node(nid) else {
                continue;
            };
            if scope_files.is_some_and(|sf| !sf.contains(&rec.file_id))
                || exclude_files.is_some_and(|ef| ef.contains(&rec.file_id))
            {
                continue;
            }
            let file_entry = self.files.get(&rec.file_id);
            let is_generated = (rec.flags & NODE_FLAG_GENERATED) != 0
                || file_entry.is_some_and(|f| f.is_generated);
            if !include_gen && is_generated {
                continue;
            }
            let is_test = (rec.flags & NODE_FLAG_TEST) != 0
                || file_entry.is_some_and(|f| f.is_test)
                || is_inline_test_symbol(&rec.qualified_name);
            if hard_exclude_tests && is_test {
                continue;
            }
            let is_exported = (rec.flags & NODE_FLAG_EXPORTED) != 0
                || matches!(&self.backend, EngineBackend::Legacy(l) if self.legacy_node(l, nid).is_some_and(|n| n.meta.is_exported));
            let file_path = file_entry.map(|f| f.path.clone()).unwrap_or_default();

            let name_low = rec.name.to_ascii_lowercase();
            let qname_low = rec.qualified_name.to_ascii_lowercase();
            let path_low = file_path.to_ascii_lowercase();

            let mut score = f64::from(acc.base_score);
            let mut reasons = acc.reasons;

            // Multi-token co-occurrence boost (+40 per additional distinct matched token).
            // Weak credits (directory-only path hits) and pure project-name tokens on
            // conceptual queries (`non_proj_count >= 2`) do not count as concept coverage.
            let distinct_toks = acc
                .matched_tokens
                .iter()
                .filter(|&&(ti, p)| {
                    p >= 20 && !(non_proj_count >= 2 && is_pure_proj_tok(tokens[ti]))
                })
                .count();
            if distinct_toks > 1 {
                score += 40.0 * ((distinct_toks - 1) as f64);
                reasons.push(format!("co-occur:{distinct_toks}"));
            }

            // Same-file multi-token co-occurrence boost
            let file_distinct = file_token_sets.get(&rec.file_id).map_or(0, HashSet::len);
            if file_distinct > 1 {
                score += 20.0 * ((file_distinct - 1).min(4) as f64);
            }

            // Exact / case-sensitive / cross-case name precision bonus.
            // On multi-word queries, dampen generic high-DF plain-word exact matches (`start`,
            // `keys`, `get`, `open`) so a common helper in an unrelated file doesn't outscore
            // a high-IDF stem+symbol match (`embeddedMCPStart` in `cmd/gortex/mcp.go`).
            // Conversely, an exact case-sensitive definition match on an identifier-shaped query
            // token (`AppContext` in `AppContext globals`) is never treated as a generic word
            // and decisively outweighs a compound-prefix + secondary-filename match.
            let mut exact_name_hit = false;
            for (ti, (raw_tok, tl, snake, compact)) in tok_forms.iter().enumerate() {
                if non_proj_count >= 2 && is_pure_proj_tok(raw_tok) {
                    continue;
                }
                let is_ident_tok = is_identifier_shaped_token(raw_tok)
                    && !(non_proj_count >= 2 && is_pure_proj_tok(raw_tok));
                let is_generic_df =
                    tokens.len() >= 2 && !is_ident_tok && tok_candidate_df[ti] >= 12;
                let generic_df_scale = if is_generic_df { 0.5 } else { 1.0 };
                let is_ident_exact_target = is_ident_tok && is_definition_kind(rec.kind);
                let matched_here = if rec.name == *raw_tok {
                    score += if is_ident_exact_target {
                        95.0
                    } else {
                        35.0 * generic_df_scale
                    };
                    true
                } else if name_low == *tl {
                    score += 22.0 * generic_df_scale;
                    true
                } else if qname_low == *tl {
                    score += 45.0 * generic_df_scale;
                    true
                } else if (!snake.is_empty() && name_low == *snake)
                    || (!compact.is_empty() && name_low == *compact)
                {
                    score += 18.0 * generic_df_scale;
                    true
                } else {
                    false
                };
                if matched_here {
                    exact_name_hit = true;
                    if is_generic_df {
                        score -= if is_exported { 24.0 } else { 38.0 };
                    }
                }
            }

            // Stem+symbol synergy: a file whose exact basename stem matches a query word
            // (`mcp.go`, `savings.go`) AND whose symbol name itself matches a *different* query
            // word (`embeddedMCPStart`, `renderSavings`) is a strong primary entrypoint.
            if tokens.len() >= 2 {
                if let Some(pv) = path_hits.get(&rec.file_id) {
                    let has_stem_with_other_sym = pv.iter().any(|&(ti_stem, m)| {
                        m == PathMatch::Stem
                            && acc
                                .symbol_matched_tokens
                                .iter()
                                .any(|&ti_sym| ti_sym != ti_stem)
                    });
                    if has_stem_with_other_sym {
                        score += 24.0;
                        reasons.push("stem-symbol-synergy".to_string());
                    }
                    // Name+stem alignment: symbol name and file basename stem corroborate the
                    // same query token (`embeddedMCPStart` in `mcp.go`, `Graph` in `graph.go`).
                    let has_name_stem_align = pv.iter().any(|&(ti_stem, m)| {
                        m == PathMatch::Stem && acc.symbol_matched_tokens.contains(&ti_stem)
                    });
                    if has_name_stem_align {
                        score += 18.0;
                        reasons.push("name-stem-align".to_string());
                    }
                }
                // Multi-token symbol name: a single identifier directly names 2+ query concepts
                // (`embeddedMCPStart`, `MCPServer`, `OAuth2PasswordBearer`, `FormatCommentResult`).
                if acc.symbol_matched_tokens.len() >= 2 {
                    score += 28.0;
                    reasons.push("multi-tok-name".to_string());
                }
            }

            // Compound name: two or more query words together name this one identifier
            // (`notification bell` -> `NotificationBell`). That is stronger evidence than any
            // one-word name (`Row`, `Update`), in proportion to how much of the name is covered.
            let compound = if is_definition_kind(rec.kind) {
                compound_name_match(&rec.name, &compound_query_words)
            } else {
                None
            };
            let mut name_bonus = 0.0;
            let mut phrases = Vec::new();
            if let Some(cm) = compound {
                let coverage = cm.covered as f64 / cm.words as f64;
                name_bonus = 40.0 * (cm.covered - 1) as f64 * coverage;
                if !cm.phrases.is_empty() {
                    name_bonus += 30.0 * coverage;
                }
                score += name_bonus;
                reasons.push(format!("compound-name:{}/{}", cm.covered, cm.words));
                phrases = cm.phrases;
            }
            // Every factor below applies to the bonus as well, so `name_bonus` stays the exact share
            // of the final score.
            macro_rules! scale_score {
                ($factor:expr) => {{
                    let factor: f64 = $factor;
                    score *= factor;
                    name_bonus *= factor;
                }};
            }

            // Private/internal leading-underscore filename demotion (`_api.py`, `_asgi.py`),
            // excluding Python package markers (`__init__.py`, `__main__.py`).
            let base_file = file_path.rsplit('/').next().unwrap_or(&file_path);
            let is_private_module_file =
                base_file.starts_with('_') && !base_file.starts_with("__");
            if is_private_module_file && !tokens.iter().any(|t| t.starts_with('_')) {
                scale_score!(0.55);
                reasons.push("private-module-file".to_string());
            }

            // PascalCase type-token overload disambiguation:
            // e.g. `DataRequest task` -> strongly bias `DataRequest.task` over `Request.task`!
            if !pascal_tokens.is_empty() && tokens.len() >= 2 {
                let mut matched_pascal_owner = false;
                for pt in &pascal_tokens {
                    let is_method_match = tokens
                        .iter()
                        .any(|t| !is_pascal_case(t) && name_low == t.to_ascii_lowercase());
                    let qname_owned = qname_low.starts_with(&format!("{pt}."))
                        || qname_low.starts_with(&format!("{pt}::"))
                        || qname_low.contains(&format!(".{pt}."))
                        || qname_low.contains(&format!("::{pt}::"));
                    let enclosing_owned = enclosing_types
                        .get(&nid)
                        .is_some_and(|owner| owner.eq_ignore_ascii_case(pt));
                    let file_owned = path_low.contains(pt);

                    if is_method_match && (qname_owned || enclosing_owned) {
                        score += 110.0;
                        reasons.push(format!("pascal-overload-bias:{pt}"));
                        matched_pascal_owner = true;
                    } else if is_method_match && file_owned {
                        score += 45.0;
                        reasons.push(format!("pascal-file-bias:{pt}"));
                        matched_pascal_owner = true;
                    }
                }
                if !matched_pascal_owner && (rec.flags & NODE_FLAG_ABSTRACT) != 0 {
                    score -= 35.0;
                    reasons.push("abstract-base-demote".to_string());
                }
            }

            if is_exported {
                score += 20.0;
            }
            if is_definition_kind(rec.kind)
                && !rec.name.starts_with('_')
                && !is_test
            {
                score += 6.0;
            }

            // Discount candidates whose *only* matched tokens are the project/repo name itself
            // on conceptual multi-word questions (`>= 2` non-project tokens alongside it).
            if non_proj_count >= 2 && !acc.matched_tokens.is_empty() {
                let all_proj_only = acc
                    .matched_tokens
                    .iter()
                    .filter(|(_, p)| *p >= 20)
                    .all(|&(ti, _)| is_pure_proj_tok(tokens[ti]));
                if all_proj_only {
                    scale_score!(0.40);
                    reasons.push("project-name-only".to_string());
                }
            }

            let is_def = is_definition_kind(rec.kind);
            let is_non_core = path_is_non_core(&file_path);
            let has_literal_file_hit = rec.kind == NodeKind::File
                && !acc.matched_lines.is_empty()
                && reasons.iter().any(|r| r == "literal-file-hit");
            let is_low_signal_kind = !has_literal_file_hit
                && matches!(
                    rec.kind,
                    NodeKind::Import | NodeKind::Export | NodeKind::Parameter | NodeKind::File
                );

            // Core-source exact definition boost (so `class FastAPI`, `APIRouter`, `Depends`,
            // `Engine`, `Flask`, `Router` in core library source rank strictly #1).
            if is_def && exact_name_hit && !is_test && !is_non_core {
                score += 20.0;
                if is_core_source_path(&file_path) {
                    score += 15.0;
                }
            }

            // P3-2 module head: the file's principal entity (`req` in `request.js`) when a
            // query word names that file.
            let stem_raw = path_terms_cache
                .get(&rec.file_id)
                .map(|p| p.stem_raw.clone())
                .unwrap_or_else(|| PathTerms::new(&file_path).stem_raw);
            let is_head = !matches!(
                rec.kind,
                NodeKind::Import | NodeKind::Export | NodeKind::Parameter | NodeKind::File | NodeKind::Field | NodeKind::Property | NodeKind::Method
            ) && is_module_head(&rec.name, &rec.qualified_name, &stem_raw);
            if is_head
                && path_hits
                    .get(&rec.file_id)
                    .is_some_and(|v| v.iter().any(|(_, m)| *m >= PathMatch::StemPrefix))
            {
                score += 45.0;
                reasons.push("module-head".to_string());
            }

            // P3-1b canonical package-file bonus: when a query term matches BOTH the file's
            // directory AND its basename (`tokens/tokens.go`, `graph/graph.go`, `mcp/server.go`
            // where dir matches another query word), boost its definitions.
            if let Some(pt) = path_terms_cache.get(&rec.file_id) {
                let mut same_tok_dir_and_stem = false;
                for variants in &path_tok {
                    for (_, stem) in variants {
                        if stem.len() >= 3
                            && pt.stem_joined == *stem
                            && pt.dir_words.iter().any(|d| d == stem)
                        {
                            same_tok_dir_and_stem = true;
                            break;
                        }
                    }
                    if same_tok_dir_and_stem {
                        break;
                    }
                }
                if same_tok_dir_and_stem && is_def && !is_test && !is_non_core {
                    score += if is_head { 56.0 } else { 44.0 };
                    reasons.push("canonical-pkg-file".to_string());
                }
            }

            // P3-1c body-BM25 file prior.
            if let Some(&prior) = file_prior.get(&rec.file_id) {
                score += f64::from(prior);
            }

            // P3-2 fields/properties/parameters in multi-word queries are usually context for
            // the type that owns them, not the answer.
            if tokens.len() >= 2
                && matches!(rec.kind, NodeKind::Field | NodeKind::Property | NodeKind::Parameter)
            {
                scale_score!(0.6);
            }

            // 2. Local nested helper function (`some_fn::inner_helper`) without export flag:
            // strongly demote so local test/closure helpers don't crowd out exported APIs.
            let local_nested_parent_underscore = rec.kind == NodeKind::Function
                && !is_exported
                && rec
                    .qualified_name
                    .rsplit_once("::")
                    .is_some_and(|(parent, _)| {
                        let parent_leaf = parent.rsplit("::").next().unwrap_or(parent);
                        parent_leaf.starts_with('_')
                    });
            let is_local_nested_fn = rec.kind == NodeKind::Function
                && !is_exported
                && rec
                    .qualified_name
                    .rsplit_once("::")
                    .is_some_and(|(parent, _)| {
                        let parent_leaf = parent.rsplit("::").next().unwrap_or(parent);
                        parent_leaf
                            .chars()
                            .next()
                            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
                    });

            // P1-3a kind multiplier: definitions 1.25x, fields/vars 1.0x, import/export/param 0.15x.
            // Synthetic `Route` nodes are down-weighted unless the query explicitly names a `/path`.
            if local_nested_parent_underscore {
                scale_score!(0.15);
                reasons.push("local-nested-fn".to_string());
            } else if is_local_nested_fn {
                scale_score!(0.45);
                reasons.push("local-nested-fn".to_string());
            } else if rec.kind == NodeKind::Route && !wants_route {
                scale_score!(0.55);
            } else if has_literal_file_hit {
                scale_score!(0.95);
            } else {
                scale_score!(kind_ranking_multiplier(rec.kind));
            }

            // P1-3a non-core directory penalty (`docs_src/`, `docs/`, `examples/`, `tutorials/`, ...)
            if !wants_non_core && is_non_core {
                scale_score!(0.20);
                reasons.push("non-core-penalty".to_string());
            }

            // Test-file penalty unless `test:` / test token was requested
            if !include_tests && is_test {
                scale_score!(0.25);
                reasons.push("test-penalty".to_string());
            }

            reasons.sort();
            reasons.dedup();
            let owner_low = qualified_owner_leaf(&rec.qualified_name)
                .or_else(|| enclosing_types.get(&nid).cloned())
                .map(|s| s.to_ascii_lowercase());
            pre_scored.push(PreScored {
                nid,
                score: score.round() as i32,
                is_test,
                is_def,
                is_low_signal_kind,
                file_path,
                start_line: rec.start_line,
                matched_tokens: acc.matched_tokens,
                reasons,
                matched_lines: acc.matched_lines,
                file_id: rec.file_id,
                kind: rec.kind,
                name_low,
                owner_low,
                is_head,
                phrases,
                name_bonus: name_bonus.round() as i32,
            });
        }

        // P3-2 graph centrality: inbound references (`log2(1 + in_degree)`) for the strongest
        // definitions, so a canonical definition outranks a same-name helper or stub.
        pre_scored.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.file_path.cmp(&b.file_path))
                .then_with(|| a.start_line.cmp(&b.start_line))
                .then_with(|| a.name_low.cmp(&b.name_low))
                .then(a.nid.cmp(&b.nid))
        });
        for item in pre_scored.iter_mut().take(200) {
            if !item.is_def || item.is_low_signal_kind {
                continue;
            }
            let inbound = self.reverse_neighbors(item.nid);
            let in_degree = inbound
                .iter()
                .filter(|e| !matches!(e.kind, EdgeKind::Contains | EdgeKind::Imports | EdgeKind::Exports))
                .count();
            if in_degree > 0 {
                let bonus = (4.0 * (1.0 + in_degree as f64).log2()).min(28.0);
                item.score += bonus.round() as i32;
            }
            // Flow-spine hub: the edges that `FLOW:` rows show (renders, callbacks, cross-tier)
            // meet at this symbol, and the query names it by phrase.
            if !item.phrases.is_empty() {
                let on_spine = EdgeFlags::SYNTHESIZED | EdgeFlags::DYNAMIC | EdgeFlags::CROSS_TIER;
                let spine_peers: HashSet<NodeId> = self
                    .forward_neighbors(item.nid)
                    .iter()
                    .chain(&inbound)
                    .filter(|e| (e.flags & on_spine) != EdgeFlags::NONE)
                    .map(|e| e.peer)
                    .collect();
                if spine_peers.len() >= 2 {
                    let bonus = (5.0 * (1.0 + spine_peers.len() as f64).log2()).min(20.0);
                    item.score += bonus.round() as i32;
                    item.name_bonus += bonus.round() as i32;
                    item.reasons.push("flow-hub".to_string());
                }
            }
        }

        // P3-2 wrapper collapse: when two same-name definitions exist and one references the
        // other (`def Depends(...): return params.Depends(...)`, re-export shims), the referenced
        // definition is canonical and inherits the wrapper's score.
        {
            let top_n = pre_scored.len().min(60);
            let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
            for (i, item) in pre_scored.iter().enumerate().take(top_n) {
                if item.is_def && !item.is_low_signal_kind {
                    by_name.entry(item.name_low.as_str()).or_default().push(i);
                }
            }
            let mut lifts: Vec<(usize, i32)> = Vec::new();
            for group in by_name.values().filter(|g| g.len() >= 2) {
                for &a in group {
                    let fwd: HashSet<NodeId> = self
                        .forward_neighbors(pre_scored[a].nid)
                        .iter()
                        .filter(|e| {
                            matches!(e.kind, EdgeKind::Calls | EdgeKind::Instantiates | EdgeKind::References)
                        })
                        .map(|e| e.peer)
                        .collect();
                    // A capitalized function that shares a type's exact name is that type's
                    // constructor shim (`def Depends(...)` next to `class Depends`).
                    let a_is_shim = matches!(pre_scored[a].kind, NodeKind::Function | NodeKind::Method)
                        && self
                            .get_node(pre_scored[a].nid)
                            .is_some_and(|r| r.name.starts_with(|c: char| c.is_ascii_uppercase()));
                    for &b in group {
                        if a == b {
                            continue;
                        }
                        let same_case_name = a_is_shim
                            && is_container_kind(pre_scored[b].kind)
                            && self.get_node(pre_scored[a].nid).map(|r| r.name)
                                == self.get_node(pre_scored[b].nid).map(|r| r.name);
                        if fwd.contains(&pre_scored[b].nid) || same_case_name {
                            lifts.push((b, pre_scored[a].score + 1));
                        }
                    }
                }
            }
            for (b, s) in lifts {
                if s > pre_scored[b].score {
                    pre_scored[b].score = s;
                    pre_scored[b].reasons.push("canonical-of-wrapper".to_string());
                }
            }
        }

        // P3-2 hierarchical max-pooling: a container that the query names (a type, or the
        // file's module head) is at least as relevant as its best member that matched a
        // *different* query word (`Engine ServeHTTP` -> `Engine`, `Context request` -> `Context`).
        if tokens.len() >= 2 {
            let strong_toks = |item: &PreScored| -> HashSet<usize> {
                item.matched_tokens
                    .iter()
                    .filter(|(_, p)| *p >= 20)
                    .map(|(t, _)| *t)
                    .collect()
            };
            let mut containers: HashMap<&str, Vec<usize>> = HashMap::new();
            let mut heads_by_file: HashMap<FileId, Vec<usize>> = HashMap::new();
            for (i, item) in pre_scored.iter().enumerate() {
                if item.is_low_signal_kind {
                    continue;
                }
                if is_container_kind(item.kind) {
                    containers.entry(item.name_low.as_str()).or_default().push(i);
                }
                if item.is_head {
                    heads_by_file.entry(item.file_id).or_default().push(i);
                }
            }
            let dir_of = |p: &str| p.rsplit_once('/').map_or(String::new(), |(d, _)| d.to_string());
            let mut lifts: Vec<(usize, i32)> = Vec::new();
            for (mi, m) in pre_scored.iter().enumerate() {
                if m.is_low_signal_kind || m.score <= 0 {
                    continue;
                }
                // Preserve explicit PascalCase-type + lowercase-method overload disambiguation
                // (`DataRequest task` -> `DataRequest.task` stays #1 above `class DataRequest`).
                if matches!(m.kind, NodeKind::Method | NodeKind::Function)
                    && m.reasons
                        .iter()
                        .any(|r| r.starts_with("pascal-overload-bias:"))
                {
                    continue;
                }
                let m_toks = strong_toks(m);
                if m_toks.is_empty() {
                    continue;
                }
                let mut owners: Vec<usize> = Vec::new();
                if let Some(owner) = m.owner_low.as_deref() {
                    if let Some(list) = containers.get(owner) {
                        let m_dir = dir_of(&m.file_path);
                        owners.extend(list.iter().copied().filter(|&ti| {
                            pre_scored[ti].file_id == m.file_id
                                || dir_of(&pre_scored[ti].file_path) == m_dir
                        }));
                    }
                }
                if let Some(list) = heads_by_file.get(&m.file_id) {
                    owners.extend(list.iter().copied());
                }
                for ti in owners {
                    if ti == mi || pre_scored[ti].is_test != m.is_test {
                        continue;
                    }
                    let t_toks = strong_toks(&pre_scored[ti]);
                    if t_toks.is_empty() || m_toks.is_subset(&t_toks) {
                        continue;
                    }
                    lifts.push((ti, m.score + 1));
                }
            }
            for (ti, s) in lifts {
                if s > pre_scored[ti].score {
                    pre_scored[ti].score = s;
                    pre_scored[ti].reasons.push("owner-of-match".to_string());
                }
            }
        }

        // P3-1d: 1-hop structural neighborhood expansion for conceptual / multi-token queries
        // (`tokens.len() >= 3`). Surfaces collaborating callees, type members, and same-file
        // related definitions (`APIRoute` -> `get_dependant` / `solve_dependencies`, `Config`
        // -> `from_envvar` / `from_file`, `Path` -> `PathRejection`) strictly below top seeds so
        // Rank #1 precision on short symbol queries is never disturbed.
        if tokens.len() >= 3 && !pre_scored.is_empty() {
            let mut present: HashSet<NodeId> = pre_scored.iter().map(|p| p.nid).collect();
            let top_score = pre_scored
                .iter()
                .filter(|p| !p.is_test && !p.is_low_signal_kind)
                .map(|p| p.score)
                .max()
                .unwrap_or(100);
            let max_expanded_score = (top_score * 75 / 100).max(40);
            let seeds: Vec<(NodeId, FileId, NodeKind, i32)> = pre_scored
                .iter()
                .filter(|p| !p.is_test && !p.is_low_signal_kind && p.is_def)
                .take(8)
                .map(|p| (p.nid, p.file_id, p.kind, p.score - p.name_bonus))
                .collect();
            let mut expanded_scores: HashMap<NodeId, (i32, &'static str)> = HashMap::new();
            let mut add_exp = |nid: NodeId, pts: i32, tag: &'static str| {
                if present.contains(&nid) {
                    return;
                }
                expanded_scores
                    .entry(nid)
                    .and_modify(|e| {
                        if pts > e.0 {
                            *e = (pts, tag);
                        }
                    })
                    .or_insert((pts, tag));
            };

            let mut base_containers: Vec<(NodeId, i32)> = Vec::new();
            for (seed_idx, &(seed_nid, seed_fid, seed_kind, seed_score)) in
                seeds.iter().enumerate()
            {
                // 1. Direct 1-hop callees & type relations
                for edge in self.forward_neighbors(seed_nid) {
                    if !matches!(
                        edge.kind,
                        EdgeKind::Calls
                            | EdgeKind::Instantiates
                            | EdgeKind::References
                            | EdgeKind::Implements
                            | EdgeKind::Extends
                    ) {
                        continue;
                    }
                    let base = (seed_score * 50 / 100).min(max_expanded_score);
                    add_exp(edge.peer, base, "1hop-callee");
                    if seed_idx < 4
                        && is_container_kind(seed_kind)
                        && matches!(edge.kind, EdgeKind::Extends | EdgeKind::Implements)
                        && !base_containers.iter().any(|(b, _)| *b == edge.peer)
                    {
                        base_containers.push((edge.peer, seed_score));
                    }
                }
                // 1b. High-relevance 1-hop callers/implementors (e.g. `Binding` <- `ShouldBind`,
                // `Layer` <- `route_layer`, `FromRequest` <- `Handler`) and exported subtypes of a
                // matched base class/trait (`SecurityBase` <- `HTTPBearer`, `OAuth2`, `APIKeyBase`).
                let mut callers_checked = 0usize;
                let mut subtypes_added = 0usize;
                for edge in self.reverse_neighbors(seed_nid) {
                    if !matches!(
                        edge.kind,
                        EdgeKind::Calls
                            | EdgeKind::Instantiates
                            | EdgeKind::References
                            | EdgeKind::Implements
                            | EdgeKind::Extends
                    ) {
                        continue;
                    }
                    callers_checked += 1;
                    if callers_checked > 80 {
                        break;
                    }
                    if let Some(crec) = self.get_node(edge.peer) {
                        if is_definition_kind(crec.kind) && !crec.name.starts_with('_') {
                            let cstems: Vec<String> = split_identifier_words_ordered(&crec.name)
                                .iter()
                                .map(|w| light_stem(w))
                                .collect();
                            if all_query_stems.iter().any(|s| cstems.contains(s)) {
                                let base = (seed_score * 48 / 100).min(max_expanded_score);
                                add_exp(edge.peer, base, "1hop-caller");
                            } else if matches!(edge.kind, EdgeKind::Extends | EdgeKind::Implements)
                                && is_container_kind(crec.kind)
                                && ((crec.flags & NODE_FLAG_EXPORTED) != 0
                                    || crec.qualified_name == crec.name)
                                && subtypes_added < 6
                            {
                                let base = (seed_score * 52 / 100).min(max_expanded_score);
                                add_exp(edge.peer, base, "1hop-subtype");
                                subtypes_added += 1;
                            }
                        }
                    }
                }
                // 2. Members contained inside a matched type/container (`Config` -> `from_envvar`, `from_file`)
                if is_container_kind(seed_kind) {
                    let mut member_cands: Vec<(usize, usize, u32, String, NodeId)> = Vec::new();
                    for edge in self.forward_neighbors(seed_nid) {
                        if edge.kind != EdgeKind::Contains {
                            continue;
                        }
                        if let Some(mrec) = self.get_node(edge.peer) {
                            if matches!(
                                mrec.kind,
                                NodeKind::Method | NodeKind::Function | NodeKind::Field | NodeKind::Property
                            ) && !mrec.name.starts_with('_')
                            {
                                let m_stems: Vec<String> = split_identifier_words_ordered(&mrec.name)
                                    .iter()
                                    .map(|w| light_stem(w))
                                    .collect();
                                let q_overlap = all_query_stems
                                    .iter()
                                    .filter(|s| m_stems.contains(s))
                                    .count();
                                let in_deg = self.reverse_neighbors(edge.peer).len();
                                member_cands.push((
                                    usize::MAX - q_overlap,
                                    usize::MAX - in_deg,
                                    mrec.start_line,
                                    mrec.qualified_name.clone(),
                                    edge.peer,
                                ));
                                if member_cands.len() >= 32 {
                                    break;
                                }
                            }
                        }
                    }
                    member_cands.sort();
                    for (_, _, _, _, peer) in member_cands.into_iter().take(10) {
                        let base = (seed_score * 48 / 100).min(max_expanded_score);
                        add_exp(peer, base, "1hop-member");
                    }
                }
                // 3. Same-file collaborating definitions whose name overlaps a query stem
                // (e.g. `Path` -> `PathRejection`, `OAuth2` -> `OAuth2PasswordBearer`)
                if tokens.len() >= 4 {
                    for nid in self.nodes_in_file_fast(seed_fid, 200) {
                        if present.contains(&nid) {
                            continue;
                        }
                        let Some(rec) = self.get_node(nid) else {
                            continue;
                        };
                        if !is_definition_kind(rec.kind)
                            || rec.kind == NodeKind::Route
                            || rec.name.starts_with('_')
                        {
                            continue;
                        }
                        let nstems: Vec<String> = split_identifier_words_ordered(&rec.name)
                            .iter()
                            .map(|w| light_stem(w))
                            .collect();
                        let hits = all_query_stems
                            .iter()
                            .filter(|s| nstems.contains(s))
                            .count();
                        if hits > 0 {
                            let base = (seed_score * 46 / 100 + (hits as i32) * 18)
                                .min(max_expanded_score);
                            add_exp(nid, base, "1hop-sibling");
                        }
                    }
                }
            }

            // 4. Bounded 2-hop inheritance/trait sibling expansion: when a top container seed
            // extends/implements an in-repo base class/trait `B` (`OAuth2 -> SecurityBase`),
            // surface `B`'s other exported subtypes (`HTTPBase`) and their concrete subtypes
            // (`HTTPBearer`), bounded by fanout so giant root traits never explode.
            let is_prod_exported_container = |nid: NodeId| -> bool {
                let Some(r) = self.get_node(nid) else {
                    return false;
                };
                if !is_container_kind(r.kind) || r.name.starts_with('_') {
                    return false;
                }
                if (r.flags & NODE_FLAG_EXPORTED) == 0 && r.qualified_name != r.name {
                    return false;
                }
                let fe = self.files.get(&r.file_id);
                let is_t = (r.flags & NODE_FLAG_TEST) != 0
                    || fe.is_some_and(|f| f.is_test)
                    || is_inline_test_symbol(&r.qualified_name);
                !((!include_tests && is_t)
                    || (!wants_non_core && fe.is_some_and(|f| path_is_non_core(&f.path))))
            };
            for (base_nid, seed_score) in base_containers.into_iter().take(3) {
                let mut direct_subs: Vec<NodeId> = Vec::new();
                for edge in self.reverse_neighbors(base_nid) {
                    if matches!(edge.kind, EdgeKind::Extends | EdgeKind::Implements)
                        && is_prod_exported_container(edge.peer)
                        && !direct_subs.contains(&edge.peer)
                    {
                        direct_subs.push(edge.peer);
                    }
                }
                if direct_subs.is_empty() || direct_subs.len() > 16 {
                    continue;
                }
                for s1 in direct_subs.into_iter().take(6) {
                    let s1_pts = (seed_score * 50 / 100).min(max_expanded_score);
                    add_exp(s1, s1_pts, "1hop-sibling-subtype");
                    let mut sub_subs: Vec<NodeId> = Vec::new();
                    for e2 in self.reverse_neighbors(s1) {
                        if matches!(e2.kind, EdgeKind::Extends | EdgeKind::Implements)
                            && is_prod_exported_container(e2.peer)
                            && !sub_subs.contains(&e2.peer)
                        {
                            sub_subs.push(e2.peer);
                        }
                    }
                    // Also check same-file containers extending a homonymous base name
                    // (when static name resolution pointed `Extends` to a same-named model
                    // class in another module instead of the local base class `s1`).
                    if let Some(s1_rec) = self.get_node(s1) {
                        for cand_nid in self.nodes_in_file_fast(s1_rec.file_id, 80) {
                            if cand_nid == s1
                                || sub_subs.contains(&cand_nid)
                                || !is_prod_exported_container(cand_nid)
                            {
                                continue;
                            }
                            let extends_s1_name = self.forward_neighbors(cand_nid).iter().any(|fe| {
                                matches!(fe.kind, EdgeKind::Extends | EdgeKind::Implements)
                                    && (fe.peer == s1
                                        || self
                                            .get_node(fe.peer)
                                            .is_some_and(|t| t.name == s1_rec.name))
                            });
                            if extends_s1_name {
                                sub_subs.push(cand_nid);
                            }
                        }
                    }
                    if !sub_subs.is_empty() && sub_subs.len() <= 8 {
                        let s2_pts = (seed_score * 48 / 100).min(max_expanded_score);
                        for s2 in sub_subs.into_iter().take(4) {
                            add_exp(s2, s2_pts, "2hop-subtype");
                        }
                    }
                }
            }

            let mut expanded_items: Vec<PreScored> = Vec::new();
            for (nid, (base_pts, tag)) in expanded_scores {
                if scope.is_some_and(|bm| !bm.contains(nid.raw())) {
                    continue;
                }
                let Some(rec) = self.get_node(nid) else {
                    continue;
                };
                if scope_files.is_some_and(|sf| !sf.contains(&rec.file_id))
                    || exclude_files.is_some_and(|ef| ef.contains(&rec.file_id))
                {
                    continue;
                }
                if matches!(
                    rec.kind,
                    NodeKind::File | NodeKind::Import | NodeKind::Export | NodeKind::Parameter | NodeKind::Route
                ) {
                    continue;
                }
                let fe = self.files.get(&rec.file_id);
                let is_generated = (rec.flags & NODE_FLAG_GENERATED) != 0
                    || fe.is_some_and(|f| f.is_generated);
                if !include_gen && is_generated {
                    continue;
                }
                let file_path = fe.map(|f| f.path.clone()).unwrap_or_default();
                let is_test = (rec.flags & NODE_FLAG_TEST) != 0
                    || fe.is_some_and(|f| f.is_test)
                    || is_inline_test_symbol(&rec.qualified_name);
                if (!include_tests && is_test) || (!wants_non_core && path_is_non_core(&file_path)) {
                    continue;
                }
                let nstems: Vec<String> = split_identifier_words_ordered(&rec.name)
                    .iter()
                    .map(|w| light_stem(w))
                    .collect();
                let stem_hits = all_query_stems
                    .iter()
                    .filter(|s| nstems.contains(s))
                    .count();
                let in_deg = self
                    .reverse_neighbors(nid)
                    .iter()
                    .filter(|e| {
                        !matches!(e.kind, EdgeKind::Contains | EdgeKind::Imports | EdgeKind::Exports)
                    })
                    .count();
                let cent = (3.0 * (1.0 + in_deg as f64).log2()).min(20.0).round() as i32;
                let exp_bonus = if (rec.flags & NODE_FLAG_EXPORTED) != 0 { 10 } else { 0 };
                let final_score = if stem_hits > 0 {
                    (base_pts + (stem_hits as i32) * 26 + cent + exp_bonus).min(max_expanded_score)
                } else if matches!(tag, "1hop-sibling-subtype" | "2hop-subtype") {
                    ((base_pts * 80 / 100) + cent + exp_bonus)
                        .min(265)
                        .min(max_expanded_score)
                } else {
                    // Unrelated 1-hop neighbors never outrank direct matches.
                    ((base_pts * 55 / 100) + cent + exp_bonus).min(155).min(max_expanded_score)
                };
                present.insert(nid);
                expanded_items.push(PreScored {
                    nid,
                    score: final_score,
                    is_test,
                    is_def: is_definition_kind(rec.kind),
                    is_low_signal_kind: false,
                    file_path,
                    start_line: rec.start_line,
                    matched_tokens: Vec::new(),
                    reasons: vec![tag.to_string()],
                    matched_lines: Vec::new(),
                    file_id: rec.file_id,
                    kind: rec.kind,
                    name_low: rec.name.to_ascii_lowercase(),
                    owner_low: qualified_owner_leaf(&rec.qualified_name)
                        .map(|s| s.to_ascii_lowercase()),
                    is_head: false,
                    phrases: Vec::new(),
                    name_bonus: 0,
                });
            }
            expanded_items.sort_by(|a, b| {
                b.score
                    .cmp(&a.score)
                    .then_with(|| b.is_def.cmp(&a.is_def))
                    .then_with(|| a.file_path.cmp(&b.file_path))
                    .then_with(|| a.start_line.cmp(&b.start_line))
                    .then_with(|| a.name_low.cmp(&b.name_low))
            });
            pre_scored.extend(expanded_items.into_iter().take(24));
        }

        // Primary deterministic sort: non-test before test (when prod matches exist), then score desc.
        let has_prod = !include_tests && pre_scored.iter().any(|m| !m.is_test);

        // W1.3: Deterministic 20-iteration anchor-only PPR + MaxIDF-weighted RRF fusion
        // for multi-term queries (preserves exact single-symbol precision).
        if tokens.len() >= 2 && pre_scored.len() >= 2 {
            let mut lex_sort_idx: Vec<usize> = (0..pre_scored.len()).collect();
            lex_sort_idx.sort_by(|&ia, &ib| {
                let a = &pre_scored[ia];
                let b = &pre_scored[ib];
                b.score
                    .cmp(&a.score)
                    .then_with(|| a.nid.cmp(&b.nid))
            });
            let anchors: Vec<(NodeId, f64)> = lex_sort_idx
                .iter()
                .filter_map(|&idx| {
                    let item = &pre_scored[idx];
                    if item.is_low_signal_kind || (has_prod && item.is_test) || item.score <= 0 {
                        return None;
                    }
                    Some((item.nid, f64::from(item.score)))
                })
                .take(8)
                .collect();
            if !anchors.is_empty() {
                let ppr_scores = crate::ppr::compute_anchor_ppr(
                    self,
                    &anchors,
                    &crate::ppr::PprConfig::default(),
                );
                if !ppr_scores.is_empty() {
                    let df_terms: Vec<String> = if bm25f_pq_terms.is_empty() {
                        tokens.iter().map(|t| t.to_ascii_lowercase()).collect()
                    } else {
                        bm25f_pq_terms.clone()
                    };
                    let df_map = self.query_terms_df_sorted(&df_terms);
                    let doc_count = self.files.len().max(1);
                    let max_idf = crate::bm25f::compute_max_idf(&df_terms, doc_count, &df_map);
                    let lexical_order: Vec<NodeId> =
                        lex_sort_idx.iter().map(|&idx| pre_scored[idx].nid).collect();
                    let fused = crate::ppr::max_idf_rrf_fuse(
                        &lexical_order,
                        &ppr_scores,
                        max_idf,
                        crate::ppr::DEFAULT_RRF_K,
                    );
                    if let Some(top_rrf) = fused.first().map(|(_, s)| *s).filter(|&v| v > 0.0) {
                        let (_, w_ppr) = crate::ppr::max_idf_rrf_weights(max_idf);
                        let rrf_by_nid: BTreeMap<NodeId, f64> = fused.into_iter().collect();
                        let ppr_set: BTreeSet<NodeId> = ppr_scores.iter().map(|s| s.nid).collect();
                        for item in &mut pre_scored {
                            if item.is_low_signal_kind || (has_prod && item.is_test) {
                                continue;
                            }
                            if let Some(&rrf) = rrf_by_nid.get(&item.nid)
                                && ppr_set.contains(&item.nid)
                            {
                                // Bounded structural RRF boost proportional to `w_ppr` (never overrides
                                // a strong exact/compound lexical winner).
                                let lift = ((rrf / top_rrf) * w_ppr * 32.0).round() as i32;
                                if lift > 0 {
                                    item.score += lift;
                                    item.reasons.push("ppr-rrf".to_string());
                                }
                            }
                        }
                    }
                }
            }
        }

        // Populate `BagEvidence` for K3 wordlist-free corpus-coverage abstention gate.
        {
            let is_compound_code_token = |t: &str| -> bool {
                if t.contains('_')
                    || t.contains('/')
                    || t.contains("::")
                    || t.contains('.')
                    || t.contains('@')
                {
                    return true;
                }
                let mut chars = t.chars();
                let first = chars.next();
                let has_upper_after_first = chars.any(char::is_uppercase);
                let has_lower = t.chars().any(char::is_lowercase);
                first.is_some() && has_upper_after_first && has_lower
            };
            let has_compound_code_match = wants_route
                || tokens.iter().enumerate().any(|(idx, tok)| {
                    if !is_compound_code_token(tok) {
                        return false;
                    }
                    if direct_hit_tokens.contains(&idx) {
                        return true;
                    }
                    let tl = tok.to_ascii_lowercase();
                    self.files
                        .values()
                        .any(|f| f.path.to_ascii_lowercase().contains(&tl))
                });

            let mut content_words: Vec<String> = Vec::new();
            let mut seen_words: HashSet<String> = HashSet::new();
            for part in raw_query.split(|c: char| !c.is_ascii_alphanumeric()) {
                let w = part.to_ascii_lowercase();
                if w.len() >= 2
                    && !crate::selector::is_nl_stopword(&w)
                    && seen_words.insert(w.clone())
                {
                    content_words.push(w);
                }
            }
            let direct_hit_words: HashSet<String> = direct_hit_tokens
                .iter()
                .filter_map(|&idx| tokens.get(idx))
                .map(|t| t.to_ascii_lowercase())
                .collect();
            let df_map = self.query_terms_df_sorted(&content_words);
            let mut matched_words = 0usize;
            for w in &content_words {
                let stem = light_stem(w);
                let stem_hit = stem != *w
                    && (bm25f_matched_terms.contains(&stem)
                        || self.lookup_exact_only(&stem).into_iter().any(is_in_scope)
                        || self.lookup_segment_only(&stem).into_iter().any(is_in_scope));
                let in_corpus = direct_hit_words.contains(w)
                    || df_map.get(w).copied().unwrap_or(0) > 0
                    || bm25f_matched_terms.contains(w)
                    || self.lookup_exact_only(w).into_iter().any(is_in_scope)
                    || self.lookup_segment_only(w).into_iter().any(is_in_scope)
                    || stem_hit
                    || self.files.values().any(|f| {
                        f.path
                            .split(|c: char| !c.is_ascii_alphanumeric())
                            .any(|seg| seg.eq_ignore_ascii_case(w))
                    });
                if in_corpus {
                    matched_words += 1;
                }
            }
            evidence_out.has_compound_code_match = has_compound_code_match;
            evidence_out.total_words = content_words.len();
            evidence_out.matched_words = matched_words;
        }

        pre_scored.sort_by(|a, b| {
            let test_ord = if has_prod {
                a.is_test.cmp(&b.is_test)
            } else {
                std::cmp::Ordering::Equal
            };
            test_ord
                .then_with(|| b.score.cmp(&a.score))
                .then_with(|| b.is_def.cmp(&a.is_def))
                .then_with(|| is_container_kind(b.kind).cmp(&is_container_kind(a.kind)))
                .then_with(|| a.file_path.cmp(&b.file_path))
                .then_with(|| a.start_line.cmp(&b.start_line))
                .then_with(|| a.name_low.cmp(&b.name_low))
        });

        // Multi-token & High-IDF rare-token slot reservation: when 2+ query tokens exist,
        // guarantee each distinct matched query token (especially rare/identifier-shaped tokens)
        // gets its highest-scoring definition represented in the leading slots so high-frequency
        // generic tokens never crowd out rare specific targets!
        if tokens.len() >= 2 && pre_scored.len() > 1 {
            let top_score = pre_scored[0].score.max(1);
            let mut best_for_tok: HashMap<usize, usize> = HashMap::new();
            for (idx, item) in pre_scored.iter().enumerate() {
                if item.is_low_signal_kind || (has_prod && item.is_test) {
                    continue;
                }
                for &(ti, pts) in &item.matched_tokens {
                    if non_proj_count >= 2 && is_pure_proj_tok(tokens[ti]) {
                        continue;
                    }
                    let is_rare_or_ident = is_identifier_shaped_token(tokens[ti])
                        || (tok_candidate_df[ti] > 0 && tok_candidate_df[ti] <= 16);
                    let min_pts = if is_rare_or_ident { 30 } else { 35 };
                    let min_ratio_num = if is_rare_or_ident { 2 } else { 4 };
                    if pts >= min_pts
                        && item.score >= min_pts
                        && item.score * 10 >= top_score * min_ratio_num
                    {
                        best_for_tok.entry(ti).or_insert(idx);
                    }
                }
            }
            if best_for_tok.len() >= 2 {
                let mut promoted_indices: Vec<usize> = Vec::with_capacity(best_for_tok.len() + 1);
                let mut seen_idx: HashSet<usize> = HashSet::new();
                // Always keep #1 overall highest-scoring match at slot 0.
                promoted_indices.push(0);
                seen_idx.insert(0);

                // Then the best definition of each query phrase, ahead of the champions below, which
                // answer for one word each. One slot per phrase: behind `MCPServer`, the name
                // `RemoveMCPServer` says nothing new about "mcp server".
                let mut answered: HashSet<usize> = pre_scored[0].phrases.iter().copied().collect();
                for (idx, item) in pre_scored.iter().enumerate().skip(1) {
                    if promoted_indices.len() > MAX_PHRASE_CHAMPIONS || item.score * 2 < top_score {
                        break;
                    }
                    if item.is_low_signal_kind
                        || (has_prod && item.is_test)
                        || item.phrases.iter().all(|p| answered.contains(p))
                    {
                        continue;
                    }
                    answered.extend(&item.phrases);
                    seen_idx.insert(idx);
                    promoted_indices.push(idx);
                }

                // Sort per-token champions: rare/identifier tokens first, then by rank index asc.
                let mut champ_entries: Vec<(bool, usize)> = best_for_tok
                    .into_iter()
                    .map(|(ti, idx)| {
                        let rare = is_identifier_shaped_token(tokens[ti])
                            || (tok_candidate_df[ti] > 0 && tok_candidate_df[ti] <= 16);
                        (!rare, idx)
                    })
                    .collect();
                champ_entries.sort_unstable();
                for (_, idx) in champ_entries {
                    if seen_idx.insert(idx) {
                        promoted_indices.push(idx);
                    }
                }

                let mut reordered = Vec::with_capacity(pre_scored.len());
                let promoted_len = promoted_indices.len();
                let mut slots: Vec<Option<PreScored>> =
                    pre_scored.into_iter().map(Some).collect();
                for idx in promoted_indices {
                    if let Some(item) = slots[idx].take() {
                        reordered.push(item);
                    }
                }
                for item in slots.into_iter().flatten() {
                    reordered.push(item);
                }
                // Lift promoted champion scores to match the slot they were promoted ahead of so
                // reported scores stay non-increasing without altering rank order.
                for i in (0..promoted_len).rev() {
                    if i + 1 < reordered.len() && reordered[i].score < reordered[i + 1].score {
                        reordered[i].score = reordered[i + 1].score;
                    }
                }
                pre_scored = reordered;
            }
        }

        // Per-file & per-name diversity spread on multi-word queries: keep at most 3 symbols
        // per file and at most 2 symbols sharing the exact same lowercase name in the leading
        // 18 slots so repeated helpers never starve collaborating files/APIs out of Tier-1.
        // Beyond slot 18, distinct-file candidates that are competitive (`score * 2 >= top_deferred`)
        // keep their slots ahead of deferred items (protecting collaborating modules like
        // `HTTPBearer` or `views`), while high-scoring deferred primary-class methods
        // (`Flask::process_response`, `Config::from_file`) supersede weak tail noise (`score * 2 < top_deferred`).
        if tokens.len() >= 2 && pre_scored.len() > 6 {
            let mut per_file: HashMap<FileId, usize> = HashMap::new();
            let mut per_name: HashMap<String, usize> = HashMap::new();
            let mut lead = Vec::with_capacity(pre_scored.len());
            let mut deferred: Vec<PreScored> = Vec::new();
            let mut weak_tail: Vec<PreScored> = Vec::new();
            let mut deferred_top_score = 0i32;
            for item in pre_scored {
                let fcount = *per_file.get(&item.file_id).unwrap_or(&0);
                let ncount = *per_name.get(&item.name_low).unwrap_or(&0);
                if has_prod && item.is_test {
                    weak_tail.push(item);
                } else if (lead.len() < 18 && (fcount >= 3 || ncount >= 2))
                    || (lead.len() < 25 && fcount >= 4)
                {
                    deferred_top_score = deferred_top_score.max(item.score);
                    deferred.push(item);
                } else if lead.len() >= 18
                    && deferred_top_score > 0
                    && item.score * 2 < deferred_top_score
                {
                    weak_tail.push(item);
                } else {
                    *per_file.entry(item.file_id).or_insert(0) += 1;
                    *per_name.entry(item.name_low.clone()).or_insert(0) += 1;
                    lead.push(item);
                }
            }
            lead.extend(deferred);
            lead.extend(weak_tail);
            pre_scored = lead;
        }

        // Enforce non-increasing reported scores after diversity / prod-over-test slot ordering
        // without changing the ranked order itself.
        let mut score_ceil = i32::MAX;
        for item in &mut pre_scored {
            if item.score > score_ceil {
                item.score = score_ceil;
            }
            score_ceil = item.score;
        }

        // Materialize full `NodeDetail` (SQLite signature/docstring lookup) ONLY for the top 80
        // winners so 190K-node repos stay sub-20ms!
        let mut ranked = Vec::with_capacity(pre_scored.len().min(80));
        for item in pre_scored.into_iter().take(80) {
            if let Some(detail) = self.node_facts(item.nid) {
                ranked.push(RankedMatch {
                    detail,
                    score: item.score,
                    match_reasons: item.reasons,
                    matched_lines: item.matched_lines,
                });
            }
        }
        ranked
    }

    fn route_node_ids(&self) -> Vec<NodeId> {
        match &self.backend {
            EngineBackend::D1(d1) => {
                let mut out: Vec<NodeId> = d1
                    .stacked
                    .base()
                    .bitmap(BitmapTag::NodeKind, u32::from(NodeKind::Route as u8))
                    .into_iter()
                    .flat_map(|bm| bm.iter())
                    .map(NodeId)
                    .filter(|&nid| d1.stacked.contains_node(nid))
                    .collect();
                for rec in &d1.delta_nodes {
                    if rec.kind == NodeKind::Route && d1.stacked.contains_node(rec.nid) {
                        out.push(rec.nid);
                    }
                }
                out.sort_unstable();
                out.dedup();
                out
            }
            EngineBackend::Legacy(leg) => leg
                .store
                .rowids_by_kind(&["route", "Route"])
                .unwrap_or_default()
                .into_iter()
                .map(|r| NodeId(r.max(1)))
                .collect(),
        }
    }

    fn match_files_for_token(&self, lower_tok: &str) -> Vec<FileId> {
        let norm = lower_tok.trim_start_matches("./").trim_start_matches('/');
        if norm.is_empty() {
            return Vec::new();
        }
        let suffix = format!("/{norm}");
        let mut exact_or_suffix = Vec::new();
        let mut contains = Vec::new();
        for (&fid, fe) in &self.files {
            let p = fe.path.to_ascii_lowercase();
            let base = p.rsplit('/').next().unwrap_or(&p);
            if p == norm || base == norm || p.ends_with(&suffix) {
                exact_or_suffix.push((fe.path.as_str(), fid));
            } else if p.contains(norm) {
                contains.push((fe.path.as_str(), fid));
            }
        }
        let mut chosen = if !exact_or_suffix.is_empty() {
            exact_or_suffix
        } else {
            contains
        };
        chosen.sort_by(|a, b| a.0.cmp(b.0));
        chosen.into_iter().map(|(_, fid)| fid).collect()
    }

    pub(crate) fn nodes_in_file_fast(&self, fid: FileId, cap: usize) -> Vec<NodeId> {
        match &self.backend {
            EngineBackend::D1(d1) => {
                let mut out = Vec::new();
                for rec in &d1.delta_nodes {
                    if rec.file_id == fid && d1.stacked.contains_node(rec.nid) {
                        out.push(rec.nid);
                        if out.len() >= cap {
                            return out;
                        }
                    }
                }
                if let Ok(mut stmt) = d1.db.conn().prepare_cached(
                    "SELECT nid FROM nodes WHERE file_id = ?1 ORDER BY start_line ASC LIMIT ?2",
                ) {
                    if let Ok(rows) =
                        stmt.query_map(rusqlite::params![fid.raw(), cap as i64], |r| {
                            r.get::<_, u32>(0)
                        })
                    {
                        for raw in rows.flatten() {
                            let nid = NodeId(raw);
                            if d1.stacked.contains_node(nid) {
                                out.push(nid);
                            }
                        }
                    }
                }
                out.sort_unstable();
                out.dedup();
                out
            }
            EngineBackend::Legacy(leg) => {
                let Some(fe) = self.files.get(&fid) else {
                    return Vec::new();
                };
                let rows = leg.store.nodes_in_file(&fe.path, Some(cap)).unwrap_or_default();
                self.legacy_cache_rows(leg, rows)
            }
        }
    }

    fn lookup_exact_only(&self, lower: &str) -> Vec<NodeId> {
        let mut out = Vec::new();
        match &self.backend {
            EngineBackend::D1(d1) => {
                for nid in d1.stacked.base().lookup_exact(lower) {
                    if d1.stacked.contains_node(nid) {
                        out.push(nid);
                    }
                }
                for rec in &d1.delta_nodes {
                    if !d1.stacked.contains_node(rec.nid) {
                        continue;
                    }
                    if rec.name.to_ascii_lowercase() == lower
                        || rec.qualified_name.to_ascii_lowercase() == lower
                    {
                        out.push(rec.nid);
                    }
                }
            }
            EngineBackend::Legacy(leg) => {
                out.extend(self.legacy_exact(leg, lower));
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    fn lookup_segment_only(&self, lower: &str) -> Vec<NodeId> {
        let mut out = Vec::new();
        match &self.backend {
            EngineBackend::D1(d1) => {
                for nid in d1.stacked.base().lookup_segment(lower) {
                    if d1.stacked.contains_node(nid) {
                        out.push(nid);
                    }
                }
                for rec in &d1.delta_nodes {
                    if !d1.stacked.contains_node(rec.nid) {
                        continue;
                    }
                    if split_identifier_segments(&rec.name)
                        .iter()
                        .any(|s| s == lower)
                        || split_identifier_segments(&rec.qualified_name)
                            .iter()
                            .any(|s| s == lower)
                    {
                        out.push(rec.nid);
                    }
                }
            }
            EngineBackend::Legacy(leg) => {
                out.extend(self.legacy_segment(leg, lower));
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    fn build_enclosing_type_index(&self) -> HashMap<NodeId, String> {
        let mut by_file: HashMap<FileId, Vec<NodeRecord>> = HashMap::new();
        for nid in self.all_live_node_ids() {
            if let Some(rec) = self.get_node(nid) {
                by_file.entry(rec.file_id).or_default().push(rec);
            }
        }
        let mut owners = HashMap::new();
        for recs in by_file.values() {
            let containers: Vec<&NodeRecord> = recs
                .iter()
                .filter(|r| {
                    matches!(
                        r.kind,
                        NodeKind::Class
                            | NodeKind::Struct
                            | NodeKind::Interface
                            | NodeKind::Trait
                            | NodeKind::Protocol
                            | NodeKind::Enum
                    )
                })
                .collect();
            for rec in recs {
                if !matches!(rec.kind, NodeKind::Method | NodeKind::Function | NodeKind::Field | NodeKind::Property) {
                    continue;
                }
                let mut best: Option<(u32, &str)> = None;
                for c in &containers {
                    if c.nid != rec.nid
                        && c.start_line <= rec.start_line
                        && rec.end_line <= c.end_line
                    {
                        let span = c.end_line.saturating_sub(c.start_line);
                        if best.is_none_or(|(bs, _)| span < bs) {
                            best = Some((span, c.name.as_str()));
                        }
                    }
                }
                if let Some((_, owner_name)) = best {
                    owners.insert(rec.nid, owner_name.to_string());
                }
            }
        }
        owners
    }

    // ========================================================================
    // Guarded Execution Flow (`flow`)
    // ========================================================================

    /// Find shortest guarded call paths between `from` and `to` symbol/selector strings.
    pub fn flow(&self, from: &str, to: &str, opts: &FlowOptions) -> Result<FlowResult> {
        let from_expr = parse_selector(from)?;
        let to_expr = parse_selector(to)?;
        let from_res = self.eval_selector(&from_expr)?;
        let to_res = self.eval_selector(&to_expr)?;
        Ok(self.flow_between_nodes(&from_res.node_ids, &to_res.node_ids, opts))
    }

    /// Find shortest guarded call paths from `sources` to `targets` across `StackedGraph`,
    /// synthesized/cross-tier edges, and `observed_edges`.
    #[must_use]
    pub fn flow_between_nodes(
        &self,
        sources: &[NodeId],
        targets: &[NodeId],
        opts: &FlowOptions,
    ) -> FlowResult {
        let max_hops = opts.max_hops.clamp(1, MAX_TRAVERSAL_DEPTH) as usize;
        let target_set: HashSet<NodeId> = targets.iter().copied().collect();
        let source_set: HashSet<NodeId> = sources.iter().copied().collect();
        let mut paths = Vec::new();
        let mut warnings = Vec::new();

        if sources.is_empty() || targets.is_empty() {
            warnings.push(EMPTY_FLOW_SET.to_string());
            return FlowResult {
                paths,
                dynamic_boundaries: Vec::new(),
                warnings,
            };
        }

        // BFS collecting shortest paths (with optional unnamed bridge limit).
        type FlowTrace = Vec<(NodeId, Option<AdjacentEdge>)>;
        let mut queue: VecDeque<(NodeId, FlowTrace)> = VecDeque::new();
        let mut best_depth: HashMap<NodeId, usize> = HashMap::new();
        for &src in sources {
            if best_depth.insert(src, 0).is_none() {
                queue.push_back((src, vec![(src, None)]));
            }
        }

        let mut reached_frontier = Vec::new();
        while let Some((curr, trace)) = queue.pop_front() {
            let hops_so_far = trace.len() - 1;
            if hops_so_far > 0 && target_set.contains(&curr) {
                let unnamed_bridges = trace[1..trace.len() - 1]
                    .iter()
                    .filter(|(n, _)| !source_set.contains(n) && !target_set.contains(n))
                    .count();
                if opts
                    .max_unnamed_bridges
                    .is_none_or(|cap| unnamed_bridges <= cap)
                {
                    if let Some(fp) = self.materialize_flow_path(&trace, unnamed_bridges) {
                        paths.push(fp);
                        if paths.len() >= opts.max_paths {
                            break;
                        }
                    }
                }
                continue;
            }
            if hops_so_far >= max_hops {
                reached_frontier.push(curr);
                continue;
            }

            let mut expanded_any = false;
            // Several callsites of one callee are parallel edges. Follow the first only, so each
            // node sequence appears once and repeats cannot use up `max_paths`. Sort peers by
            // canonical location rather than raw `NodeId` so Bit-31 worktree IDs never shift
            // path discovery order.
            let mut expanded_peers: HashSet<NodeId> = HashSet::new();
            let mut fwd = self.forward_neighbors(curr);
            fwd.sort_by(|a, b| {
                self.canonical_node_sort_key(a.peer)
                    .cmp(&self.canonical_node_sort_key(b.peer))
                    .then_with(|| (a.kind as u8).cmp(&(b.kind as u8)))
                    .then_with(|| a.callsite_line.cmp(&b.callsite_line))
            });
            for edge in fwd {
                if !is_flow_traversable_edge(&edge, opts) || !expanded_peers.insert(edge.peer) {
                    continue;
                }
                if trace.iter().any(|(n, _)| *n == edge.peer) {
                    continue;
                }
                let next_depth = hops_so_far + 1;
                if let Some(cap) = opts.max_unnamed_bridges {
                    let inter_count = trace.len().saturating_sub(1);
                    if !target_set.contains(&edge.peer) && inter_count > cap {
                        continue;
                    }
                }
                if best_depth
                    .get(&edge.peer)
                    .is_some_and(|&d| d + 1 < next_depth)
                {
                    continue;
                }
                best_depth
                    .entry(edge.peer)
                    .and_modify(|d| *d = (*d).min(next_depth))
                    .or_insert(next_depth);

                let mut next_trace = trace.clone();
                next_trace.push((edge.peer, Some(edge)));
                queue.push_back((edge.peer, next_trace));
                expanded_any = true;
            }
            if !expanded_any {
                reached_frontier.push(curr);
            }
        }

        // Check dynamic boundaries on sources + terminal frontier nodes when paths are missing
        // or when a path rides a dynamic edge.
        let mut slice_seeds: Vec<NodeId> = Vec::new();
        for &n in sources.iter().take(4) {
            slice_seeds.push(n);
        }
        for &n in reached_frontier.iter().take(6) {
            if !slice_seeds.contains(&n) {
                slice_seeds.push(n);
            }
        }
        let dynamic_boundaries = self.demand_slice_boundaries(&slice_seeds, opts.slice_budget);

        FlowResult {
            paths,
            dynamic_boundaries,
            warnings,
        }
    }

    fn materialize_flow_path(
        &self,
        trace: &[(NodeId, Option<AdjacentEdge>)],
        unnamed_bridge_count: usize,
    ) -> Option<FlowPath> {
        let mut nodes = Vec::with_capacity(trace.len());
        let mut hops = Vec::with_capacity(trace.len().saturating_sub(1));
        let mut has_observed = false;
        let mut has_cross_tier = false;

        for (i, (nid, edge_opt)) in trace.iter().enumerate() {
            nodes.push(*nid);
            if i == 0 {
                continue;
            }
            let prev_nid = trace[i - 1].0;
            let edge = edge_opt.as_ref()?;
            let from_rec = self.get_node(prev_nid)?;
            let to_rec = self.get_node(*nid)?;
            let from_file = self
                .files
                .get(&from_rec.file_id)
                .map(|f| f.path.clone())
                .unwrap_or_default();
            let to_file = self
                .files
                .get(&to_rec.file_id)
                .map(|f| f.path.clone())
                .unwrap_or_default();
            let ann = self.edge_annotation(prev_nid, *nid, edge.kind);
            let observed = edge.flags.contains(EdgeFlags::OBSERVED);
            let cross_tier = edge.flags.contains(EdgeFlags::CROSS_TIER);
            let dynamic = edge.flags.contains(EdgeFlags::DYNAMIC);
            let synthesized = edge.flags.contains(EdgeFlags::SYNTHESIZED);
            has_observed |= observed;
            has_cross_tier |= cross_tier;

            let dynamic_desc = ann.as_ref().and_then(describe_synthesized_hop);
            let (dynamic_label, registered_at) = match dynamic_desc {
                Some((lbl, reg)) => (Some(lbl), reg),
                None => (None, ann.as_ref().and_then(|a| a.registered_at.clone())),
            };
            let via = ann
                .as_ref()
                .and_then(|a| a.synth_by.clone().or_else(|| a.channel.clone()))
                .or_else(|| {
                    if cross_tier {
                        Some("contract".to_string())
                    } else if synthesized {
                        Some("synthesized".to_string())
                    } else {
                        None
                    }
                });
            let when_guard = ann.and_then(|a| a.guard);

            let provenance = edge.flags.provenance();
            let confidence = if edge.confidence == 0 {
                provenance.default_confidence_u8()
            } else {
                edge.confidence.min(100)
            };

            hops.push(FlowHop {
                from_nid: prev_nid,
                from_name: from_rec.qualified_name,
                from_file,
                from_line: from_rec.start_line,
                to_nid: *nid,
                to_name: to_rec.qualified_name,
                to_file,
                to_line: to_rec.start_line,
                edge_kind: edge.kind,
                callsite_line: edge.callsite_line,
                via,
                when_guard,
                observed,
                cross_tier,
                dynamic,
                synthesized,
                confidence,
                provenance,
                dynamic_label,
                registered_at,
            });
        }

        let (weakest_confidence, weakest_provenance) = compute_weakest_hop(&hops);
        Some(FlowPath {
            nodes,
            hops,
            unnamed_bridge_count,
            has_observed,
            has_cross_tier,
            weakest_confidence,
            weakest_provenance,
        })
    }

    // ========================================================================
    // Transitive Impact Radius (`blast`)
    // ========================================================================

    /// Compute transitive caller/callee impact radius partitioned into production callers,
    /// cross-tier contract consumers, and affected tests (static + `[OBS]`).
    ///
    /// `target` is a selector, or a contract: a route (`/api/orders`, `POST /api/orders`), a
    /// contract key (`http::POST::/api/orders`, `table::orders`), or the bare name of a contract
    /// that no symbol matches.
    pub fn blast(&self, target: &str, depth: u8) -> Result<BlastResult> {
        self.blast_with_limit(target, depth, 0)
    }

    /// Compute transitive impact radius with optional `repo:` seed scoping and caller-location
    /// seed disambiguation while still traversing callers across all repositories.
    pub fn blast_scoped(
        &self,
        target: &str,
        depth: u8,
        caller_limit: usize,
        repo_filter: Option<&str>,
        active_prefix: Option<&str>,
    ) -> Result<BlastResult> {
        let full = self.blast_with_limit(target, depth, caller_limit)?;
        if full.seeds.is_empty() {
            return Ok(full);
        }
        if let Some(pat) = repo_filter.map(str::trim).filter(|s| !s.is_empty()) {
            let allowed = self.file_ids_for_repo_pattern(Some(pat), active_prefix);
            let seeds: Vec<NodeId> = full
                .seeds
                .iter()
                .filter(|s| self.get_node(s.nid).is_some_and(|n| allowed.contains(&n.file_id)))
                .map(|s| s.nid)
                .collect();
            return Ok(self.blast_nodes_with_limit(&seeds, depth, caller_limit));
        }
        if let Some(pfx) = active_prefix
            .map(|p| p.trim_matches('/'))
            .filter(|p| !p.is_empty())
            && full.seeds.len() > 1
        {
            let pfx_slash = format!("{pfx}/");
            let local_seeds: Vec<NodeId> = full
                .seeds
                .iter()
                .filter(|s| s.file_path.starts_with(&pfx_slash))
                .map(|s| s.nid)
                .collect();
            if !local_seeds.is_empty() && local_seeds.len() < full.seeds.len() {
                return Ok(self.blast_nodes_with_limit(&local_seeds, depth, caller_limit));
            }
        }
        Ok(full)
    }

    /// Compute transitive impact radius with an explicit caller cap (`0` = unlimited).
    pub fn blast_with_limit(
        &self,
        target: &str,
        depth: u8,
        caller_limit: usize,
    ) -> Result<BlastResult> {
        let groups = self.contract_target_groups(target);
        if !groups.is_empty() {
            let mut res = self.blast_contracts(&groups, depth);
            apply_blast_truncation(&mut res, caller_limit);
            return Ok(res);
        }
        if is_contract_shaped(target) {
            let trimmed = target.trim();
            let exact_non_route: Vec<NodeId> = self
                .lookup_symbol_nodes(trimmed)
                .into_iter()
                .filter(|&nid| {
                    self.get_node(nid).is_some_and(|rec| {
                        !matches!(
                            rec.kind,
                            NodeKind::File
                                | NodeKind::Import
                                | NodeKind::Export
                                | NodeKind::Route
                        ) && rec.name.eq_ignore_ascii_case(trimmed)
                    })
                })
                .collect();
            return Ok(self.blast_nodes_with_limit(&exact_non_route, depth, caller_limit));
        }
        let mut expr = match parse_selector(target) {
            Ok(expr) => expr,
            // `/api/orders/{id}` is no selector, but it is a well-formed route that nobody serves.
            Err(_) if is_contract_shaped(target) => {
                return Ok(self.blast_nodes_with_limit(&[], depth, caller_limit));
            }
            Err(err) => return Err(err.into()),
        };
        if !target.trim_start().starts_with("file:")
            && let SelectorExpr::Predicate(Predicate::File(ref pat)) = expr
            && !pat.contains('/')
            && self.match_files_by_pattern(pat).is_empty()
        {
            expr = SelectorExpr::Predicate(Predicate::Sym {
                name: pat.clone(),
                bare: true,
            });
        }
        let eval = self.eval_selector(&expr)?;
        let mut requested = Vec::new();
        expr.requested_symbols(&mut requested);
        let mut seeds = eval.node_ids;
        if !requested.is_empty()
            && !requested.iter().any(|r| r.contains('*') || r.contains('?'))
            && self.file_by_path(target.trim()).is_none()
        {
            let wanted: Vec<(String, String, String, String)> = requested
                .iter()
                .map(|r| {
                    let w = crate::simulate::fold_symbol(r);
                    let suf = format!(".{w}");
                    let pref = format!("{w}.");
                    let mid = format!(".{w}.");
                    (w, suf, pref, mid)
                })
                .collect();
            seeds.retain(|&nid| {
                self.get_node(nid).is_some_and(|rec| {
                    !matches!(rec.kind, NodeKind::File | NodeKind::Import | NodeKind::Export)
                        && ({
                            let rn = crate::simulate::fold_symbol(&rec.name);
                            let rq = crate::simulate::fold_symbol(&rec.qualified_name);
                            wanted.iter().any(|(w, suf, pref, mid)| {
                                rn == *w
                                    || rq == *w
                                    || rq.ends_with(suf)
                                    || rq.starts_with(pref)
                                    || rq.contains(mid)
                            })
                        })
                })
            });
            if requested.len() == 1 {
                seeds = self.prefer_exact_case(requested[0], seeds);
            }
        } else {
            seeds = self.prefer_exact_case(target, seeds);
        }
        let mut res = self.blast_nodes_with_limit(&seeds, depth, caller_limit);
        res.warnings.extend(eval.warnings);
        Ok(res)
    }

    /// Keep only the symbols spelled exactly like `target`, when there are any.
    ///
    /// The symbol lookup folds case styles, so `create_shipment` also finds the `createShipment`
    /// that calls it. A blast radius must not start from its own caller. A path spells every
    /// symbol of its file, because most callers link to the symbols and not to the file.
    pub(crate) fn prefer_exact_case(&self, target: &str, nids: Vec<NodeId>) -> Vec<NodeId> {
        let target = target.trim();
        let qualified = target.replace('.', "::");
        let exact_pref = format!("{qualified}::");
        let exact_mid = format!("::{qualified}::");
        let file = self.file_by_path(target).map(|f| f.file_id);
        let exact: Vec<NodeId> = nids
            .iter()
            .copied()
            .filter(|&n| {
                self.get_node(n).is_some_and(|r| {
                    let q = r.qualified_name.replace('.', "::");
                    file == Some(r.file_id)
                        || r.name == target
                        || q == qualified
                        || q.starts_with(&exact_pref)
                        || q.contains(&exact_mid)
                })
            })
            .collect();
        if exact.is_empty() { nids } else { exact }
    }

    /// Contract groups that `target` names, see [`contract_group_matches`].
    fn contract_groups_named(&self, target: &str) -> Vec<&ContractGroup> {
        self.all_contract_groups()
            .0
            .iter()
            .filter(|g| contract_group_matches(g, target))
            .collect()
    }

    /// True when the index holds a non-plumbing symbol matching `target` with exact case.
    pub(crate) fn has_exact_case_symbol(&self, target: &str) -> bool {
        let trimmed = target.trim();
        let qualified = trimmed.replace('.', "::");
        let suffix_colon = format!("::{trimmed}");
        let suffix_dot = format!(".{trimmed}");
        self.lookup_symbol_nodes(trimmed).into_iter().any(|nid| {
            self.get_node(nid).is_some_and(|r| {
                !matches!(r.kind, NodeKind::File | NodeKind::Import | NodeKind::Export)
                    && (r.name == trimmed
                        || r.qualified_name == trimmed
                        || r.qualified_name.replace('.', "::") == qualified
                        || r.qualified_name.ends_with(&suffix_colon)
                        || r.qualified_name.ends_with(&suffix_dot))
            })
        })
    }

    /// Contract groups that a blast of `target` starts from. A bare word names a contract when
    /// it matches no symbol, or when it matches a contract key with exact case while every symbol
    /// match is only case-insensitive (e.g. `env::DB_URL` vs Terraform `variable "db_url"`).
    pub(crate) fn contract_target_groups(&self, target: &str) -> Vec<&ContractGroup> {
        let trimmed = target.trim();
        let groups = self.contract_groups_named(trimmed);
        if groups.is_empty() || is_contract_shaped(trimmed) {
            return groups;
        }
        let has_non_plumbing_symbol = self.lookup_symbol_nodes(trimmed).into_iter().any(|nid| {
            self.get_node(nid).is_some_and(|r| {
                !matches!(r.kind, NodeKind::File | NodeKind::Import | NodeKind::Export)
            })
        });
        if !has_non_plumbing_symbol {
            return groups;
        }
        let exact_case_contract = groups.iter().any(|g| {
            g.key == trimmed || g.key.rsplit("::").next() == Some(trimmed)
        });
        if exact_case_contract && !self.has_exact_case_symbol(trimmed) {
            groups
        } else {
            Vec::new()
        }
    }

    /// Nodes on both sides of `groups`: the definitions, and each consumer with the kind of its
    /// link. In a group with method drift the producers serve another method, so they are left out.
    fn contract_sides(&self, groups: &[&ContractGroup]) -> (Vec<NodeId>, Vec<(NodeId, EdgeKind)>) {
        let mut definitions: Vec<NodeId> = Vec::new();
        let mut consumers: Vec<(NodeId, EdgeKind)> = Vec::new();
        for group in groups {
            if !is_method_drift(group) {
                for ep in group.producers.iter().chain(&group.schemas) {
                    if let Some(rec) = self.resolve_contract_endpoint_node(ep)
                        && !definitions.contains(&rec.nid)
                    {
                        definitions.push(rec.nid);
                    }
                }
            }
            let kind = match group.contract_type {
                ContractKind::Table | ContractKind::Migration | ContractKind::Env => {
                    EdgeKind::References
                }
                _ => EdgeKind::Calls,
            };
            for ep in &group.consumers {
                if let Some(rec) = self.resolve_contract_endpoint_node(ep)
                    && !consumers.iter().any(|(n, _)| *n == rec.nid)
                {
                    consumers.push((rec.nid, kind));
                }
            }
        }
        (definitions, consumers)
    }

    /// A file that holds a definition (`schema.sql`) holds others too, so its dependents say
    /// nothing about this one.
    fn without_files(&self, nids: &[NodeId]) -> Vec<NodeId> {
        nids.iter()
            .copied()
            .filter(|&n| self.get_node(n).is_some_and(|r| r.kind != NodeKind::File))
            .collect()
    }

    /// Find HTTP client consumers whose URL carries an unresolved base-URL prefix
    /// (`/{unresolved_prefix}/...`) matching one of the given producer `(method, path)` routes.
    fn unresolved_prefix_consumers_for_http_routes(
        &self,
        groups: &[ContractGroup],
        producer_routes: &[(String, String, Option<&ContractEndpoint>)],
        exclude_keys: &HashSet<&str>,
    ) -> (Vec<(NodeId, EdgeKind)>, Vec<ImpactedContractConsumer>) {
        let mut linked: Vec<(NodeId, EdgeKind)> = Vec::new();
        let mut consumers: Vec<ImpactedContractConsumer> = Vec::new();
        if producer_routes.is_empty() {
            return (linked, consumers);
        }
        let mut seen_linked: HashSet<NodeId> = HashSet::new();
        let mut seen_consumers: HashSet<(String, String, u32)> = HashSet::new();
        let unresolved_marker = pano_contracts::escape::UNRESOLVED_PREFIX;
        for other in groups {
            if other.contract_type != ContractKind::Http
                || other.consumers.is_empty()
                || exclude_keys.contains(other.key.as_str())
            {
                continue;
            }
            let Some((cons_verb, cons_path)) = split_http_method_and_path(&other.key) else {
                continue;
            };
            let Some(suffix) = cons_path.strip_prefix(unresolved_marker) else {
                continue;
            };
            if suffix.is_empty() || suffix == "/" || !suffix.starts_with('/') {
                continue;
            }
            let max_segments =
                crate::simulate::unresolved_prefix_max_segments(groups, &cons_verb, suffix);
            let matched = producer_routes.iter().find(|(prod_verb, prod_path, _)| {
                let verb_matches = cons_verb == *prod_verb
                    || cons_verb == "ANY"
                    || *prod_verb == "ANY";
                verb_matches
                    && crate::simulate::unresolved_suffix_matches_route(prod_path, suffix)
                    && crate::simulate::http_path_segment_count(prod_path) == max_segments
            });
            let Some((_, _, producer_ep)) = matched else {
                continue;
            };
            for cons in &other.consumers {
                if seen_consumers.insert((other.key.clone(), cons.file_path.clone(), cons.line)) {
                    consumers.push(impacted_consumer(other, cons, *producer_ep));
                }
                if let Some(rec) = self.resolve_contract_endpoint_node(cons)
                    && seen_linked.insert(rec.nid)
                {
                    linked.push((rec.nid, EdgeKind::Calls));
                }
            }
        }
        (linked, consumers)
    }

    /// Impact radius of contracts: seeds are their definitions, direct callers their consumers.
    fn blast_contracts(&self, groups: &[&ContractGroup], depth: u8) -> BlastResult {
        let max_depth = depth.clamp(1, MAX_TRAVERSAL_DEPTH);
        let (definitions, mut consumers) = self.contract_sides(groups);
        let starts = self.without_files(&definitions);
        let mut contract_consumers: Vec<ImpactedContractConsumer> = groups
            .iter()
            .flat_map(|group| {
                let producer = group.producers.first().or_else(|| group.schemas.first());
                group.consumers.iter().map(move |cons| impacted_consumer(group, cons, producer))
            })
            .collect();

        let producer_routes: Vec<(String, String, Option<&ContractEndpoint>)> = groups
            .iter()
            .filter(|g| g.contract_type == ContractKind::Http)
            .filter_map(|g| {
                let (m, p) = split_http_method_and_path(&g.key)?;
                let producer = g.producers.first().or_else(|| g.schemas.first());
                Some((m, p, producer))
            })
            .collect();
        if !producer_routes.is_empty() {
            let exclude_keys: HashSet<&str> = groups.iter().map(|g| g.key.as_str()).collect();
            let (all_groups, _) = self.all_contract_groups();
            let (extra_linked, extra_consumers) = self.unresolved_prefix_consumers_for_http_routes(
                all_groups,
                &producer_routes,
                &exclude_keys,
            );
            for (nid, kind) in extra_linked {
                if !consumers.iter().any(|(n, _)| *n == nid) {
                    consumers.push((nid, kind));
                }
            }
            contract_consumers.extend(extra_consumers);
        }

        let (direct_callers, transitive_callers) =
            self.caller_radius(&starts, &consumers, max_depth);
        let mut tested = starts.clone();
        tested.extend(consumers.iter().map(|(n, _)| *n));

        let mut seeds: Vec<NodeDetail> = definitions
            .iter()
            .filter_map(|&n| self.get_node_detail(n))
            .collect();
        seeds.sort_by(|a, b| {
            a.file_path
                .cmp(&b.file_path)
                .then_with(|| a.start_line.cmp(&b.start_line))
                .then_with(|| a.qualified_name.cmp(&b.qualified_name))
                .then_with(|| a.nid.cmp(&b.nid))
        });
        let total = direct_callers.len().saturating_add(transitive_callers.len());
        let mut blast = BlastResult {
            seeds,
            depth: max_depth,
            direct_callers,
            transitive_callers,
            callees: self.callees_of(&starts),
            contract_consumers,
            affected_tests: tia_for_symbols(self, &tested, max_depth).affected_tests,
            returned: total,
            total,
            truncated: false,
            warnings: Vec::new(),
        };
        self.load_blast_signatures(&mut blast);
        blast
    }

    /// Symbols whose tests a change to `target` can affect: the seeds of its blast, and for a
    /// contract also the consumers.
    #[must_use]
    pub fn blast_test_seeds(&self, target: &str, blast: &BlastResult) -> Vec<NodeId> {
        let groups = self.contract_target_groups(target);
        if groups.is_empty() {
            return blast.seeds.iter().map(|s| s.nid).collect();
        }
        let (definitions, mut consumers) = self.contract_sides(&groups);
        let producer_routes: Vec<(String, String, Option<&ContractEndpoint>)> = groups
            .iter()
            .filter(|g| g.contract_type == ContractKind::Http)
            .filter_map(|g| {
                let (m, p) = split_http_method_and_path(&g.key)?;
                let producer = g.producers.first().or_else(|| g.schemas.first());
                Some((m, p, producer))
            })
            .collect();
        if !producer_routes.is_empty() {
            let exclude_keys: HashSet<&str> = groups.iter().map(|g| g.key.as_str()).collect();
            let (all_groups, _) = self.all_contract_groups();
            let (extra_linked, _) = self.unresolved_prefix_consumers_for_http_routes(
                all_groups,
                &producer_routes,
                &exclude_keys,
            );
            for (nid, kind) in extra_linked {
                if !consumers.iter().any(|(n, _)| *n == nid) {
                    consumers.push((nid, kind));
                }
            }
        }
        let mut seeds = self.without_files(&definitions);
        seeds.extend(consumers.iter().map(|(n, _)| *n));
        seeds
    }

    /// Compute transitive impact radius from an explicit list of seed `NodeId`s.
    #[must_use]
    pub fn blast_nodes(&self, seeds: &[NodeId], depth: u8) -> BlastResult {
        self.blast_nodes_with_limit(seeds, depth, 0)
    }

    /// Compute transitive impact radius from explicit seed `NodeId`s with caller cap (`0` = unlimited).
    #[must_use]
    pub fn blast_nodes_with_limit(
        &self,
        seeds: &[NodeId],
        depth: u8,
        caller_limit: usize,
    ) -> BlastResult {
        let mut blast = self.blast_without_signatures(seeds, depth);
        apply_blast_truncation(&mut blast, caller_limit);
        self.load_blast_signatures(&mut blast);
        blast
    }

    fn load_blast_signatures(&self, blast: &mut BlastResult) {
        self.load_signatures(&mut blast.direct_callers);
        self.load_signatures(&mut blast.transitive_callers);
        self.load_signatures(&mut blast.callees);
    }

    fn load_signatures(&self, symbols: &mut [ImpactedSymbol]) {
        for symbol in symbols {
            symbol.signature = self.get_node_detail(symbol.nid).and_then(|d| d.signature);
        }
    }

    /// The graph part of [`Self::blast_nodes`]. A `find` keeps few of these symbols, and each
    /// signature costs a database read.
    fn blast_without_signatures(&self, seeds: &[NodeId], depth: u8) -> BlastResult {
        let max_depth = depth.clamp(1, MAX_TRAVERSAL_DEPTH);
        let seed_set: HashSet<NodeId> = seeds.iter().copied().collect();
        let mut seed_details: Vec<NodeDetail> = seeds
            .iter()
            .filter_map(|&n| self.get_node_detail(n))
            .collect();
        seed_details.sort_by(|a, b| {
            a.file_path
                .cmp(&b.file_path)
                .then_with(|| a.start_line.cmp(&b.start_line))
                .then_with(|| a.qualified_name.cmp(&b.qualified_name))
                .then_with(|| a.nid.cmp(&b.nid))
        });

        // Cross-tier contract consumers linked to seed files or seed nodes
        let seed_files: HashSet<FileId> = seed_details.iter().map(|d| d.file_id).collect();
        let mut contract_consumers = Vec::new();
        let mut extra_linked: Vec<(NodeId, EdgeKind)> = Vec::new();
        {
            let (groups, _) = self.all_contract_groups();
            let (served, handler_nids) = self.http_routes_served_by(&seed_details, groups);
            // A handler stands for its own routes only, not for the other routes of its file.
            let route_files: HashSet<FileId> = seed_details
                .iter()
                .filter(|d| !handler_nids.contains(&d.nid))
                .map(|d| d.file_id)
                .collect();
            let mut touched_http_routes: Vec<(String, String, Option<&ContractEndpoint>)> =
                Vec::new();
            let mut touched_keys: HashSet<&str> = HashSet::new();
            for group in groups {
                let is_http = group.contract_type == ContractKind::Http;
                let is_served = is_http
                    && split_http_method_and_path(&group.key).is_some_and(|(method, path)| {
                        served
                            .iter()
                            .any(|(m, p)| *p == path && http_methods_match(m, &method))
                    });
                let files = if is_http { &route_files } else { &seed_files };
                let touched_producer = group
                    .producers
                    .iter()
                    .chain(&group.schemas)
                    .find(|ep| {
                        if is_http && !is_served && !files.contains(&ep.file_id) {
                            return false;
                        }
                        is_served
                            || ep.nid.is_some_and(|n| seed_set.contains(&n))
                            || files.contains(&ep.file_id)
                    });
                if let Some(prod) = touched_producer {
                    if is_http
                        && let Some((m, p)) = split_http_method_and_path(&group.key)
                    {
                        touched_keys.insert(group.key.as_str());
                        touched_http_routes.push((m, p, Some(prod)));
                    }
                    for cons in &group.consumers {
                        // A consumer can be a seed too: it still consumes the contract.
                        if cons.nid.is_some() && cons.nid == prod.nid {
                            continue;
                        }
                        contract_consumers.push(impacted_consumer(group, cons, Some(prod)));
                    }
                }
            }
            if !touched_http_routes.is_empty() {
                let (unresolved_linked, unresolved_consumers) = self
                    .unresolved_prefix_consumers_for_http_routes(
                        groups,
                        &touched_http_routes,
                        &touched_keys,
                    );
                extra_linked.extend(
                    unresolved_linked
                        .into_iter()
                        .filter(|(nid, _)| !seed_set.contains(nid)),
                );
                contract_consumers.extend(unresolved_consumers);
            }
        }

        let (direct_callers, transitive_callers) =
            self.caller_radius(seeds, &extra_linked, max_depth);
        let callees = self.callees_of(seeds);

        // Affected tests (static + [OBS] observed via TIA)
        let mut tia_seeds: Vec<NodeId> = seeds.to_vec();
        for (nid, _) in &extra_linked {
            if !tia_seeds.contains(nid) {
                tia_seeds.push(*nid);
            }
        }
        let tia = tia_for_symbols(self, &tia_seeds, max_depth);

        let total = direct_callers.len().saturating_add(transitive_callers.len());
        BlastResult {
            seeds: seed_details,
            depth: max_depth,
            direct_callers,
            transitive_callers,
            callees,
            contract_consumers,
            affected_tests: tia.affected_tests,
            returned: total,
            total,
            truncated: false,
            warnings: Vec::new(),
        }
    }

    /// Canonical location/name sort key independent of raw `NodeId` (so Bit-31 worktree
    /// overlay IDs order identically to fresh-index IDs).
    pub(crate) fn canonical_node_sort_key(&self, nid: NodeId) -> (String, u32, String, u8) {
        let Some(rec) = self.get_node(nid) else {
            return (String::new(), u32::MAX, String::new(), u8::MAX);
        };
        let fp = self
            .files
            .get(&rec.file_id)
            .map(|f| f.path.clone())
            .unwrap_or_default();
        (fp, rec.start_line, rec.qualified_name, rec.kind as u8)
    }

    /// Direct and transitive callers of `seeds` within `max_depth` hops. `linked` are further
    /// direct callers that a contract connects and that may have no graph edge.
    ///
    /// A seed that calls another seed is one of its direct callers.
    fn caller_radius(
        &self,
        seeds: &[NodeId],
        linked: &[(NodeId, EdgeKind)],
        max_depth: u8,
    ) -> (Vec<ImpactedSymbol>, Vec<ImpactedSymbol>) {
        let seed_set: HashSet<NodeId> = seeds.iter().copied().collect();
        let mut direct = Vec::new();
        let mut transitive = Vec::new();
        let mut reached: HashSet<NodeId> = HashSet::new();
        let mut level: Vec<NodeId> = Vec::new();
        for &s in seeds {
            if !level.contains(&s) {
                level.push(s);
            }
        }
        level.sort_by_key(|&n| self.canonical_node_sort_key(n));
        let mut linked_next: Vec<NodeId> = Vec::new();
        for &(nid, kind) in linked {
            if reached.insert(nid)
                && let Some(detail) = self.node_facts(nid)
            {
                if !(detail.is_test
                    && (detail.kind == NodeKind::File
                        || crate::observed::is_test_case(self, &detail)))
                {
                    direct.push(impacted_symbol(detail, 1, kind, EdgeFlags::CROSS_TIER));
                }
                if !seed_set.contains(&nid) {
                    linked_next.push(nid);
                }
            }
        }

        // Expand BFS level-by-level in canonical `(peer_location, edge_kind_priority, curr_location)`
        // order so Bit-31 worktree overlay `NodeId`s never flip which edge kind claims a node.
        for dist in 0..max_depth {
            let mut candidates: Vec<(AdjacentEdge, NodeId)> = Vec::new();
            for &curr in &level {
                for edge in self.reverse_neighbors(curr) {
                    let is_seed = seed_set.contains(&edge.peer);
                    if edge.kind == EdgeKind::Contains
                        || (is_seed && (dist > 0 || edge.peer == curr))
                        || reached.contains(&edge.peer)
                    {
                        continue;
                    }
                    candidates.push((edge, curr));
                }
            }
            candidates.sort_by(|(ea, ca), (eb, cb)| {
                self.canonical_node_sort_key(ea.peer)
                    .cmp(&self.canonical_node_sort_key(eb.peer))
                    .then_with(|| {
                        blast_edge_kind_priority(ea.kind).cmp(&blast_edge_kind_priority(eb.kind))
                    })
                    .then_with(|| {
                        self.canonical_node_sort_key(*ca)
                            .cmp(&self.canonical_node_sort_key(*cb))
                    })
                    .then_with(|| ea.callsite_line.cmp(&eb.callsite_line))
            });

            let mut next_level: Vec<NodeId> = if dist == 0 {
                std::mem::take(&mut linked_next)
            } else {
                Vec::new()
            };
            for (edge, _curr) in candidates {
                if !reached.insert(edge.peer) {
                    continue;
                }
                let is_seed = seed_set.contains(&edge.peer);
                let Some(detail) = self.node_facts(edge.peer) else {
                    continue;
                };
                if !(detail.is_test
                    && (detail.kind == NodeKind::File
                        || crate::observed::is_test_case(self, &detail)))
                {
                    let item = impacted_symbol(detail, dist + 1, edge.kind, edge.flags);
                    if dist == 0 {
                        direct.push(item);
                    } else {
                        transitive.push(item);
                    }
                }
                if !is_seed {
                    next_level.push(edge.peer);
                }
            }
            if next_level.is_empty() {
                break;
            }
            next_level.sort_by_key(|&n| self.canonical_node_sort_key(n));
            next_level.dedup();
            level = next_level;
        }
        sort_impacted(&mut direct);
        sort_impacted(&mut transitive);
        (direct, transitive)
    }

    /// Symbols that `seeds` use directly, without the seeds themselves.
    fn callees_of(&self, seeds: &[NodeId]) -> Vec<ImpactedSymbol> {
        let mut seen: HashSet<NodeId> = seeds.iter().copied().collect();
        let mut callees = Vec::new();
        let mut candidates: Vec<(AdjacentEdge, NodeId)> = Vec::new();
        for &s in seeds {
            for edge in self.forward_neighbors(s) {
                if edge.kind != EdgeKind::Contains && !seen.contains(&edge.peer) {
                    candidates.push((edge, s));
                }
            }
        }
        candidates.sort_by(|(ea, ca), (eb, cb)| {
            self.canonical_node_sort_key(ea.peer)
                .cmp(&self.canonical_node_sort_key(eb.peer))
                .then_with(|| {
                    blast_edge_kind_priority(ea.kind).cmp(&blast_edge_kind_priority(eb.kind))
                })
                .then_with(|| {
                    self.canonical_node_sort_key(*ca)
                        .cmp(&self.canonical_node_sort_key(*cb))
                })
                .then_with(|| ea.callsite_line.cmp(&eb.callsite_line))
        });
        for (edge, _) in candidates {
            if seen.insert(edge.peer)
                && let Some(detail) = self.node_facts(edge.peer)
            {
                callees.push(impacted_symbol(detail, 1, edge.kind, edge.flags));
            }
        }
        sort_impacted(&mut callees);
        callees
    }

    /// `(method, path)` of each HTTP route that a seed serves, and the seeds that serve one.
    fn http_routes_served_by(
        &self,
        seeds: &[NodeDetail],
        groups: &[ContractGroup],
    ) -> (HashSet<(String, String)>, HashSet<NodeId>) {
        let mut served = HashSet::new();
        let mut handlers = HashSet::new();
        for seed in seeds.iter().filter(|d| d.kind != NodeKind::File) {
            let routes: Vec<NodeDetail> = self
                .reverse_neighbors(seed.nid)
                .into_iter()
                .filter_map(|e| self.get_node_detail(e.peer))
                .filter(|d| d.kind == NodeKind::Route)
                .collect();
            for group in groups.iter().filter(|g| g.contract_type == ContractKind::Http) {
                let serves = !is_method_drift(group)
                    && group.producers.iter().any(|ep| {
                        ep.nid == Some(seed.nid)
                            || routes.iter().any(|r| {
                                ep.nid == Some(r.nid)
                                    || (ep.file_id == r.file_id && ep.line == r.start_line)
                            })
                    });
                if serves
                    && let Some((method, path)) = split_http_method_and_path(&group.key)
                {
                    served.insert((method, path));
                    handlers.insert(seed.nid);
                }
            }
        }
        (served, handlers)
    }

    // ========================================================================
    // Topology & Tarjan SCC Circular Import Detector (`map`)
    // ========================================================================

    /// Build package/file dependency graph, Tarjan SCC circular import cycles,
    /// entrypoints, and `R` direct-dependents counts.
    pub fn map(&self, filter_expr: Option<&str>) -> Result<MapResult> {
        let allowed_files: Option<HashSet<FileId>> = match filter_expr {
            Some(raw) if !raw.trim().is_empty() => {
                let expr = parse_selector(raw)?;
                let eval = self.eval_selector(&expr)?;
                Some(eval.file_ids.into_iter().collect())
            }
            _ => None,
        };

        let mut file_adj: BTreeMap<FileId, BTreeSet<FileId>> = BTreeMap::new();
        let mut file_rev: BTreeMap<FileId, BTreeSet<FileId>> = BTreeMap::new();
        let mut import_adj: BTreeMap<FileId, BTreeSet<FileId>> = BTreeMap::new();
        let mut entrypoint_files: HashSet<FileId> = HashSet::new();

        for &fid in self.files.keys() {
            if allowed_files.as_ref().is_none_or(|s| s.contains(&fid)) {
                file_adj.entry(fid).or_default();
                file_rev.entry(fid).or_default();
                import_adj.entry(fid).or_default();
            }
        }

        for nid in self.all_live_node_ids() {
            let Some(src_rec) = self.get_node(nid) else {
                continue;
            };
            if !allowed_files
                .as_ref()
                .is_none_or(|s| s.contains(&src_rec.file_id))
            {
                continue;
            }
            if (src_rec.flags & NODE_FLAG_ENTRYPOINT) != 0
                || src_rec.kind == NodeKind::Route
                || (src_rec.kind == NodeKind::Function && src_rec.name == "main")
            {
                entrypoint_files.insert(src_rec.file_id);
            }

            for edge in self.forward_neighbors(nid) {
                if edge.kind == EdgeKind::Contains {
                    continue;
                }
                let Some(dst_rec) = self.get_node(edge.peer) else {
                    continue;
                };
                if src_rec.file_id == dst_rec.file_id {
                    continue;
                }
                if !allowed_files
                    .as_ref()
                    .is_none_or(|s| s.contains(&dst_rec.file_id))
                {
                    continue;
                }
                file_adj
                    .entry(src_rec.file_id)
                    .or_default()
                    .insert(dst_rec.file_id);
                file_rev
                    .entry(dst_rec.file_id)
                    .or_default()
                    .insert(src_rec.file_id);
                if edge.kind == EdgeKind::Imports {
                    import_adj
                        .entry(src_rec.file_id)
                        .or_default()
                        .insert(dst_rec.file_id);
                }
            }
        }

        // Tarjan SCC over file import graph (fallback to all cross-file edges only for files
        // participating in explicit import cycles).
        let sccs = tarjan_scc(&import_adj);
        let mut cycles = Vec::new();
        for scc in sccs {
            if scc.len() < 2 {
                continue;
            }
            let mut file_pairs: Vec<(String, FileId)> = scc
                .into_iter()
                .filter_map(|fid| self.files.get(&fid).map(|f| (f.path.clone(), fid)))
                .collect();
            file_pairs.sort_by(|a, b| a.0.cmp(&b.0));
            let mut pkg_names = BTreeSet::new();
            for &(_, fid) in &file_pairs {
                if let Some(fe) = self.files.get(&fid) {
                    if let Some(pe) = self.packages.get(&fe.pkg_id) {
                        pkg_names.insert(pe.name.clone());
                    }
                }
            }
            cycles.push(ImportCycle {
                files: file_pairs.iter().map(|(p, _)| p.clone()).collect(),
                file_ids: file_pairs.iter().map(|(_, id)| *id).collect(),
                packages: pkg_names.into_iter().collect(),
            });
        }
        cycles.sort_by(|a, b| a.files.cmp(&b.files));

        let mut pkg_edges_set: BTreeSet<(PackageId, PackageId)> = BTreeSet::new();
        let mut pkg_rev: HashMap<PackageId, HashSet<PackageId>> = HashMap::new();
        let mut file_edges = Vec::new();

        for (&from_fid, dsts) in &file_adj {
            let from_pkg = self.files.get(&from_fid).map(|f| f.pkg_id);
            for &to_fid in dsts {
                file_edges.push((from_fid, to_fid));
                if let (Some(fp), Some(tp)) = (from_pkg, self.files.get(&to_fid).map(|f| f.pkg_id))
                {
                    if fp != tp {
                        pkg_edges_set.insert((fp, tp));
                        pkg_rev.entry(tp).or_default().insert(fp);
                    }
                }
            }
        }

        let mut files_out = Vec::new();
        let mut pkg_files: HashMap<PackageId, (usize, usize, BTreeMap<String, usize>)> =
            HashMap::new();

        for fe in self.all_files() {
            if !allowed_files.as_ref().is_none_or(|s| s.contains(&fe.file_id)) {
                continue;
            }
            let pkg_name = self
                .packages
                .get(&fe.pkg_id)
                .map(|p| p.name.clone())
                .unwrap_or_default();
            let direct_dependents = file_rev.get(&fe.file_id).map_or(0, BTreeSet::len);
            let direct_dependencies = file_adj.get(&fe.file_id).map_or(0, BTreeSet::len);
            let is_ep = entrypoint_files.contains(&fe.file_id) || file_looks_like_entrypoint(&fe.path);
            if is_ep {
                entrypoint_files.insert(fe.file_id);
            }
            files_out.push(MapFileNode {
                file_id: fe.file_id,
                path: fe.path.clone(),
                pkg_id: fe.pkg_id,
                pkg_name,
                language: fe.language_name.clone(),
                node_count: fe.node_count,
                is_test: fe.is_test,
                is_generated: fe.is_generated,
                is_entrypoint: is_ep,
                direct_dependents,
                direct_dependencies,
            });

            let entry = pkg_files.entry(fe.pkg_id).or_default();
            entry.0 += 1;
            entry.1 += fe.node_count as usize;
            *entry.2.entry(fe.language_name.clone()).or_insert(0) += 1;
        }

        let mut packages_out = Vec::new();
        for pe in self.all_packages() {
            let (fc, nc, langs) = pkg_files.remove(&pe.pkg_id).unwrap_or_default();
            if allowed_files.is_some() && fc == 0 {
                continue;
            }
            packages_out.push(MapPackageNode {
                pkg_id: pe.pkg_id,
                name: pe.name.clone(),
                root_path: pe.root_path.clone(),
                ecosystem: pe.ecosystem.clone(),
                file_count: fc,
                node_count: nc,
                direct_dependents: pkg_rev.get(&pe.pkg_id).map_or(0, HashSet::len),
                languages: langs,
            });
        }

        let mut entrypoints: Vec<String> = entrypoint_files
            .into_iter()
            .filter_map(|fid| self.files.get(&fid).map(|f| f.path.clone()))
            .collect();
        entrypoints.sort();

        Ok(MapResult {
            packages: packages_out,
            files: files_out,
            file_edges,
            package_edges: pkg_edges_set.into_iter().collect(),
            cycles,
            entrypoints,
        })
    }

    // ========================================================================
    // Persisted Cross-Boundary Contracts (`contracts`) — Zero Disk Scans!
    // ========================================================================

    /// Query persisted contracts + ordered migrations directly from SQLite (zero disk scans).
    pub fn contracts(&self, filter: &ContractQuery) -> Result<ContractsReport> {
        let mut report = ContractsReport {
            groups: Vec::new(),
            total_records: 0,
            matched_count: 0,
            orphan_count: 0,
            drift_count: 0,
            undef_count: 0,
        };
        let mut add = |g: Cow<'_, ContractGroup>| {
            let endpoints = || {
                g.producers.iter().chain(&g.consumers).chain(&g.schemas).chain(&g.migrations)
            };
            let in_scope = filter
                .pkg_ids
                .as_ref()
                .is_none_or(|pkgs| endpoints().any(|ep| pkgs.contains(&ep.pkg_id)))
                && filter
                    .file_ids
                    .as_ref()
                    .is_none_or(|fids| endpoints().any(|ep| fids.contains(&ep.file_id)))
                && (filter.statuses.is_empty() || filter.statuses.contains(&g.status));
            if !in_scope {
                return;
            }
            match g.status {
                ContractStatus::Matched => report.matched_count += 1,
                ContractStatus::Orphan => report.orphan_count += 1,
                ContractStatus::Drift => report.drift_count += 1,
                ContractStatus::Undef => report.undef_count += 1,
            }
            report.groups.push(g.into_owned());
        };
        let total_records = if filter.types.is_empty() && filter.key_contains.is_none() {
            let (groups, total) = self.all_contract_groups();
            groups.iter().for_each(|g| add(Cow::Borrowed(g)));
            *total
        } else {
            let (groups, total) = self.group_contracts(filter);
            groups.into_iter().for_each(|g| add(Cow::Owned(g)));
            total
        };
        report.total_records = total_records;
        Ok(report)
    }

    /// Every contract group of the repository, with the number of records.
    fn all_contract_groups(&self) -> &(Vec<ContractGroup>, usize) {
        self.contract_groups
            .get_or_init(|| self.group_contracts(&ContractQuery::default()))
    }

    /// Groups of the records that pass the `types` and `key_contains` filters, with the number of
    /// records before the filters.
    fn group_contracts(&self, filter: &ContractQuery) -> (Vec<ContractGroup>, usize) {
        let all = self.persisted_contracts();
        let total_records = all.len();

        // Group across the full repository BEFORE applying `file_ids`/`pkg_ids` filters so
        // cross-file / cross-language contracts retain both producer and consumer endpoints
        // and compute their true Matched/Drift/Orphan status.
        let mut grouped: BTreeMap<(ContractKind, String), Vec<PersistedContract>> = BTreeMap::new();
        for rec in all {
            if !filter.types.is_empty() && !filter.types.contains(&rec.contract_type) {
                continue;
            }
            if let Some(ref sub) = filter.key_contains {
                if !rec
                    .key
                    .to_ascii_lowercase()
                    .contains(&sub.to_ascii_lowercase())
                {
                    continue;
                }
            }
            let norm_key = normalize_contract_key(rec.contract_type, &rec.key);
            grouped
                .entry((rec.contract_type, norm_key))
                .or_default()
                .push(rec);
        }

        // Fold concrete consumer HTTP paths (e.g. `fetch('/things/1')`) into matching
        // parameterized producer templates (e.g. `/things/{param}`) strictly when no exact
        // static producer serves the concrete path.
        let producer_http_paths: BTreeSet<String> = grouped
            .iter()
            .filter_map(|((ctype, key), recs)| {
                (*ctype == ContractKind::Http
                    && recs
                        .iter()
                        .any(|r| matches!(r.role, ContractRole::Producer | ContractRole::Schema)))
                .then(|| split_http_method_and_path(key).map(|(_, p)| p))
                .flatten()
            })
            .collect();
        if !producer_http_paths.is_empty() {
            let mut template_rekey: Vec<(String, Vec<String>)> = Vec::new();
            for ((ctype, key), recs) in &grouped {
                if *ctype != ContractKind::Http
                    || recs
                        .iter()
                        .any(|r| matches!(r.role, ContractRole::Producer | ContractRole::Schema))
                {
                    continue;
                }
                let Some((verb, c_path)) = split_http_method_and_path(key) else {
                    continue;
                };
                if producer_http_paths.contains(&c_path) {
                    continue;
                }
                let tpl_paths = pano_contracts::best_matching_http_templates(
                    &c_path,
                    producer_http_paths.iter().map(String::as_str),
                );
                if !tpl_paths.is_empty() {
                    let targets: Vec<String> = tpl_paths
                        .into_iter()
                        .map(|tp| format!("http::{verb}::{tp}"))
                        .collect();
                    template_rekey.push((key.clone(), targets));
                }
            }
            for (old_key, targets) in template_rekey {
                if let Some(recs) = grouped.remove(&(ContractKind::Http, old_key)) {
                    for tgt in targets {
                        grouped
                            .entry((ContractKind::Http, tgt))
                            .or_default()
                            .extend(recs.iter().cloned());
                    }
                }
            }
        }

        // Merge wildcard HTTP `ANY` consumers/producers (e.g. `fetch('/api/x')` ->
        // `http::ANY::/api/x`) into specific-verb HTTP groups sharing the same normalized path.
        let mut http_by_path: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (ctype, key) in grouped.keys() {
            if *ctype == ContractKind::Http
                && let Some((_, path)) = split_http_method_and_path(key)
            {
                http_by_path.entry(path).or_default().push(key.clone());
            }
        }
        let mut any_merges: Vec<(String, Vec<String>)> = Vec::new();
        for keys in http_by_path.values() {
            let mut any_keys = Vec::new();
            let mut specific_keys = Vec::new();
            for k in keys {
                if let Some((verb, _)) = split_http_method_and_path(k) {
                    if verb == "ANY" {
                        any_keys.push(k.clone());
                    } else {
                        specific_keys.push(k.clone());
                    }
                }
            }
            if !any_keys.is_empty() && !specific_keys.is_empty() {
                for ak in any_keys {
                    any_merges.push((ak, specific_keys.clone()));
                }
            }
        }
        for (any_key, targets) in any_merges {
            if let Some(any_recs) = grouped.remove(&(ContractKind::Http, any_key)) {
                for tgt in targets {
                    if let Some(entry) = grouped.get_mut(&(ContractKind::Http, tgt)) {
                        entry.extend(any_recs.iter().cloned());
                    }
                }
            }
        }

        // Build raw groups with full repo endpoints so status classification is exact.
        let mut raw_groups: Vec<ContractGroup> = Vec::new();
        for ((ctype, key), records) in grouped {
            let key = show_unresolved_prefix(key, &records);
            let mut producers = Vec::new();
            let mut consumers = Vec::new();
            let mut schemas = Vec::new();
            let mut migrations = Vec::new();

            for r in records {
                let symbol_name = r
                    .nid
                    .and_then(|n| self.get_node(n))
                    .map(|node| node.qualified_name);
                let any_method = ctype == ContractKind::Http
                    && split_http_method_and_path(&r.key).is_some_and(|(verb, _)| verb == "ANY");
                let ep = ContractEndpoint {
                    any_method,
                    file_id: r.file_id,
                    file_path: r.file_path,
                    line: r.line,
                    role: r.role,
                    seq_order: r.seq_order,
                    pkg_id: r.pkg_id,
                    nid: r.nid,
                    symbol_name,
                    confidence: r.confidence,
                    source_tag: r.source_tag,
                    meta_json: r.meta_json,
                };
                match r.role {
                    ContractRole::Producer => producers.push(ep),
                    ContractRole::Consumer => consumers.push(ep),
                    ContractRole::Schema => schemas.push(ep),
                    ContractRole::Migration => migrations.push(ep),
                }
            }
            migrations.sort_by_key(|m| m.seq_order.unwrap_or(0));

            let (status, drift_reason) =
                classify_contract_status(ctype, &producers, &consumers, &schemas, &migrations);

            raw_groups.push(ContractGroup {
                contract_type: ctype,
                key,
                status,
                producers,
                consumers,
                schemas,
                migrations,
                drift_reason,
            });
        }

        // Detect HTTP method drift: a consumer-only specific-verb HTTP group sharing the
        // exact normalized path with a producer-having group of a different HTTP verb.
        let mut prod_by_http_path: HashMap<String, Vec<(String, Vec<ContractEndpoint>)>> =
            HashMap::new();
        for g in &raw_groups {
            if g.contract_type == ContractKind::Http
                && !g.producers.is_empty()
                && let Some((verb, path)) = split_http_method_and_path(&g.key)
                && verb != "ANY"
            {
                prod_by_http_path
                    .entry(path)
                    .or_default()
                    .push((verb, g.producers.clone()));
            }
        }
        for g in &mut raw_groups {
            if g.contract_type == ContractKind::Http
                && g.producers.is_empty()
                && !g.consumers.is_empty()
                && let Some((c_verb, path)) = split_http_method_and_path(&g.key)
                && c_verb != "ANY"
                && let Some(prods) = prod_by_http_path.get(&path)
            {
                // Each producer of the path is a side of the drift. Verbs differ from `c_verb`,
                // because a group of that verb would hold its producer.
                let verbs: Vec<&str> = prods.iter().map(|(verb, _)| verb.as_str()).collect();
                g.producers.extend(prods.iter().flat_map(|(_, eps)| eps.iter().cloned()));
                g.status = ContractStatus::Drift;
                g.drift_reason = Some(format!(
                    "{METHOD_DRIFT_PREFIX} on {path}: consumer uses {c_verb}, producer serves {}",
                    verbs.join(", ")
                ));
            }
        }

        // Env-prefixed HTTP consumer groups (`/{unresolved_prefix}/...`) whose suffix matches
        // an existing HTTP producer route at max segment depth are linked via unresolved base URL
        // rather than true orphan endpoints.
        let prod_http_routes: Vec<(String, String, String)> = raw_groups
            .iter()
            .filter(|g| g.contract_type == ContractKind::Http && !g.producers.is_empty())
            .filter_map(|g| {
                let (v, p) = split_http_method_and_path(&g.key)?;
                Some((v, p, g.key.clone()))
            })
            .collect();
        let unresolved_marker = pano_contracts::escape::UNRESOLVED_PREFIX;
        let mut matched_prod_keys: HashSet<String> = HashSet::new();
        let mut consumer_matches: Vec<(usize, String)> = Vec::new();
        for (idx, g) in raw_groups.iter().enumerate() {
            if g.contract_type == ContractKind::Http
                && g.status == ContractStatus::Orphan
                && g.producers.is_empty()
                && !g.consumers.is_empty()
                && let Some((c_verb, c_path)) = split_http_method_and_path(&g.key)
                && let Some(suffix) = c_path.strip_prefix(unresolved_marker)
                && !suffix.is_empty()
                && suffix != "/"
                && suffix.starts_with('/')
            {
                let max_segs =
                    crate::simulate::unresolved_prefix_max_segments(&raw_groups, &c_verb, suffix);
                let matched: Vec<&String> = prod_http_routes
                    .iter()
                    .filter(|(p_verb, p_path, _)| {
                        (c_verb == *p_verb || c_verb == "ANY" || p_verb == "ANY")
                            && crate::simulate::unresolved_suffix_matches_route(p_path, suffix)
                            && crate::simulate::http_path_segment_count(p_path) >= max_segs
                    })
                    .map(|(_, _, pk)| pk)
                    .collect();
                if let Some(&first_pk) = matched.first() {
                    consumer_matches.push((idx, first_pk.clone()));
                    for pk in matched {
                        matched_prod_keys.insert(pk.clone());
                    }
                }
            }
        }
        for (idx, prod_key) in consumer_matches {
            raw_groups[idx].status = ContractStatus::Matched;
            raw_groups[idx].drift_reason = Some(format!(
                "matched `{prod_key}` via unresolved base URL suffix"
            ));
        }
        for g in &mut raw_groups {
            if g.contract_type == ContractKind::Http
                && g.status == ContractStatus::Orphan
                && !g.producers.is_empty()
                && matched_prod_keys.contains(&g.key)
            {
                g.status = ContractStatus::Matched;
                g.drift_reason = Some("matched consumer via unresolved base URL suffix".to_owned());
            }
        }

        (raw_groups, total_records)
    }

    // ========================================================================
    // Type Hierarchy (`implementations`)
    // ========================================================================

    /// Compute type hierarchy ancestors (`extends`/`implements`/`overrides` forward)
    /// and subtypes/implementors (`extends`/`implements`/`overrides` reverse).
    pub fn implementations(&self, symbol: &str) -> Result<TypeHierarchyResult> {
        let all_candidates = self.lookup_symbol_nodes(symbol);
        let suffix = format!("::{symbol}");
        let is_type = |k: NodeKind| {
            matches!(
                k,
                NodeKind::Class
                    | NodeKind::Interface
                    | NodeKind::Trait
                    | NodeKind::Struct
                    | NodeKind::Protocol
                    | NodeKind::Enum
                    | NodeKind::TypeAlias
            )
        };
        let exact_case: Vec<NodeDetail> = all_candidates
            .iter()
            .filter_map(|&n| self.get_node_detail(n))
            .filter(|d| d.name == symbol || d.qualified_name == symbol || d.qualified_name.ends_with(&suffix))
            .collect();
        let exact_ci: Vec<NodeDetail> = if exact_case.is_empty() {
            let sym_low = symbol.to_ascii_lowercase();
            let suf_low = suffix.to_ascii_lowercase();
            all_candidates
                .iter()
                .filter_map(|&n| self.get_node_detail(n))
                .filter(|d| {
                    let n_low = d.name.to_ascii_lowercase();
                    let q_low = d.qualified_name.to_ascii_lowercase();
                    n_low == sym_low || q_low == sym_low || q_low.ends_with(&suf_low)
                })
                .collect()
        } else {
            exact_case
        };
        let mut targets: Vec<NodeDetail> = if exact_ci.iter().any(|d| is_type(d.kind)) {
            exact_ci.into_iter().filter(|d| is_type(d.kind)).collect()
        } else {
            exact_ci
        };
        targets.sort_by(|a, b| {
            a.file_path
                .cmp(&b.file_path)
                .then_with(|| a.start_line.cmp(&b.start_line))
                .then_with(|| a.qualified_name.cmp(&b.qualified_name))
        });
        let seed_nids: Vec<NodeId> = targets.iter().map(|d| d.nid).collect();

        let ancestors = self.walk_hierarchy(&seed_nids, true);
        let subtypes = self.walk_hierarchy(&seed_nids, false);
        let implementation_count = subtypes.len();

        Ok(TypeHierarchyResult {
            targets,
            ancestors,
            subtypes,
            implementation_count,
        })
    }

    fn walk_hierarchy(&self, seeds: &[NodeId], forward: bool) -> Vec<TypeRelation> {
        let mut visited: HashSet<NodeId> = seeds.iter().copied().collect();
        let mut queue: VecDeque<(NodeId, u8)> = seeds.iter().map(|&n| (n, 0)).collect();
        let mut out = Vec::new();

        while let Some((curr, depth)) = queue.pop_front() {
            if depth >= MAX_TRAVERSAL_DEPTH {
                continue;
            }
            let edges = if forward {
                self.forward_neighbors(curr)
            } else {
                self.reverse_neighbors(curr)
            };
            for edge in edges {
                if !matches!(
                    edge.kind,
                    EdgeKind::Extends | EdgeKind::Implements | EdgeKind::Overrides
                ) {
                    continue;
                }
                if !visited.insert(edge.peer) {
                    continue;
                }
                if let Some(rec) = self.get_node(edge.peer) {
                    let file_path = self
                        .files
                        .get(&rec.file_id)
                        .map(|f| f.path.clone())
                        .unwrap_or_default();
                    out.push(TypeRelation {
                        nid: rec.nid,
                        name: rec.name,
                        qualified_name: rec.qualified_name,
                        kind: rec.kind,
                        file_path,
                        start_line: rec.start_line,
                        edge_kind: edge.kind,
                        depth: depth + 1,
                    });
                    queue.push_back((edge.peer, depth + 1));
                }
            }
        }
        out.sort_by(|a, b| {
            a.depth
                .cmp(&b.depth)
                .then_with(|| a.file_path.cmp(&b.file_path))
                .then_with(|| a.start_line.cmp(&b.start_line))
                .then_with(|| a.qualified_name.cmp(&b.qualified_name))
        });
        out
    }
}

// ============================================================================
// Helpers
// ============================================================================

#[derive(Default)]
struct FastScopePlan {
    include_files: Option<HashSet<FileId>>,
    exclude_files: HashSet<FileId>,
    sql_prefix: Option<String>,
    force_exclude_tests: bool,
    force_exclude_gen: bool,
}

#[derive(Default)]
struct EvalCollector {
    extra_file_ids: Vec<FileId>,
    flows: Vec<FlowPath>,
    contracts: Option<ContractsReport>,
    cycles: Option<Vec<ImportCycle>>,
    dead_code: Option<DeadCodeReport>,
    orphans: Option<UnreachableFilesReport>,
    literal_hits: Vec<LiteralHit>,
    warnings: Vec<String>,
}

fn load_d1_packages(db: &PanoDb) -> Result<HashMap<PackageId, PackageEntry>> {
    let mut map = HashMap::new();
    let mut stmt = db.conn().prepare(
        "SELECT pkg_id, name, root_path, ecosystem, manifest_rel, flags FROM packages",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(PackageEntry {
            pkg_id: PackageId(r.get::<_, u32>(0)?),
            name: r.get(1)?,
            root_path: r.get(2)?,
            ecosystem: r.get(3)?,
            manifest_rel: r.get(4)?,
            flags: r.get::<_, u32>(5)?,
        })
    })?;
    for row in rows {
        let p = row?;
        map.insert(p.pkg_id, p);
    }
    Ok(map)
}

fn load_d1_files(db: &PanoDb) -> Result<(HashMap<FileId, FileEntry>, HashMap<String, FileId>)> {
    let mut files = HashMap::new();
    let mut by_path = HashMap::new();
    let mut stmt = db.conn().prepare(
        "SELECT file_id, path, pkg_id, language, size, node_count, flags FROM files",
    )?;
    let rows = stmt.query_map([], |r| {
        let fid = FileId(r.get::<_, u32>(0)?);
        let path: String = r.get(1)?;
        let pkg_id = PackageId(r.get::<_, u32>(2)?);
        let lang = r.get::<_, u8>(3)?;
        let size = r.get::<_, i64>(4)?;
        let node_count = r.get::<_, u32>(5)?;
        let flags = r.get::<_, u32>(6)?;
        Ok((fid, path, pkg_id, lang, size, node_count, flags))
    })?;
    for row in rows {
        let (fid, path, pkg_id, lang, size, node_count, flags) = row?;
        let is_generated = (flags & 1) != 0 || path_looks_like_generated(&path);
        let is_test = (flags & 2) != 0 || path_looks_like_test(&path);
        by_path.insert(path.clone(), fid);
        files.insert(
            fid,
            FileEntry {
                file_id: fid,
                path,
                pkg_id,
                language: lang,
                language_name: language_code_to_name(lang).to_string(),
                size,
                node_count,
                flags,
                is_test,
                is_generated,
            },
        );
    }
    Ok((files, by_path))
}

fn load_d1_observed_edges(db: &PanoDb) -> Result<Vec<ObservedEdgeInfo>> {
    let mut out = Vec::new();
    let mut stmt = db.conn().prepare(
        "SELECT src_nid, dst_nid, source_kind, test_nid, hit_count, confidence, observed_at
         FROM observed_edges",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(ObservedEdgeInfo {
            src_nid: NodeId(r.get::<_, u32>(0)?),
            dst_nid: NodeId(r.get::<_, u32>(1)?),
            source_kind: r.get::<_, u8>(2)?,
            test_nid: r.get::<_, u32>(3)?,
            hit_count: r.get::<_, u32>(4)?,
            confidence: r.get::<_, u8>(5)?,
            observed_at: r.get::<_, i64>(6)?,
        })
    })?;
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn index_observed(
    list: &[ObservedEdgeInfo],
) -> (
    HashMap<NodeId, Vec<ObservedEdgeInfo>>,
    HashMap<NodeId, Vec<ObservedEdgeInfo>>,
) {
    let mut by_src: HashMap<NodeId, Vec<ObservedEdgeInfo>> = HashMap::new();
    let mut by_dst: HashMap<NodeId, Vec<ObservedEdgeInfo>> = HashMap::new();
    for item in list {
        by_src.entry(item.src_nid).or_default().push(item.clone());
        by_dst.entry(item.dst_nid).or_default().push(item.clone());
    }
    (by_src, by_dst)
}

fn node_matches_bitmap_tag(
    rec: &NodeRecord,
    files: &HashMap<FileId, FileEntry>,
    tag: BitmapTag,
    key: u32,
) -> bool {
    match tag {
        BitmapTag::NodeKind => u32::from(rec.kind as u8) == key,
        BitmapTag::PackageId => rec.pkg_id.raw() == key,
        BitmapTag::Language => u32::from(rec.lang) == key,
        BitmapTag::IsTest => {
            (rec.flags & NODE_FLAG_TEST) != 0
                || files.get(&rec.file_id).is_some_and(|f| f.is_test)
        }
        BitmapTag::IsGenerated => {
            (rec.flags & NODE_FLAG_GENERATED) != 0
                || files.get(&rec.file_id).is_some_and(|f| f.is_generated)
        }
        BitmapTag::IsExported => (rec.flags & NODE_FLAG_EXPORTED) != 0,
        BitmapTag::IsEntrypoint => (rec.flags & NODE_FLAG_ENTRYPOINT) != 0,
    }
}

fn observed_matches_filter(obs: &ObservedEdgeInfo, filter: ObservedSourceFilter) -> bool {
    match filter {
        ObservedSourceFilter::All => true,
        ObservedSourceFilter::Coverage => matches!(obs.source_kind, 1..=4),
        ObservedSourceFilter::Trace => obs.source_kind >= 5,
        ObservedSourceFilter::Test => obs.test_nid != 0 || matches!(obs.source_kind, 1..=4),
    }
}

fn is_flow_traversable_edge(edge: &AdjacentEdge, opts: &FlowOptions) -> bool {
    if !opts.include_observed && edge.flags.contains(EdgeFlags::OBSERVED) {
        return false;
    }
    if !opts.include_cross_tier && edge.flags.contains(EdgeFlags::CROSS_TIER) {
        return false;
    }
    matches!(
        edge.kind,
        EdgeKind::Calls
            | EdgeKind::References
            | EdgeKind::Instantiates
            | EdgeKind::Overrides
            | EdgeKind::Implements
            | EdgeKind::Extends
            | EdgeKind::Decorates
    )
}

fn parse_edge_annotation(
    synth_by: Option<String>,
    metadata_json: Option<String>,
    registered_at: Option<String>,
) -> EdgeAnnotation {
    let mut guard = None;
    let mut channel = None;
    let mut effective_synth = synth_by;
    let mut effective_reg = registered_at;
    if let Some(ref raw) = metadata_json {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
            if let Some(g) = val
                .get("when")
                .or_else(|| val.get("guard"))
                .or_else(|| val.get("condition"))
                .and_then(|v| v.as_str())
            {
                guard = Some(g.to_string());
            }
            if let Some(ch) = val
                .get("channel")
                .or_else(|| val.get("via"))
                .and_then(|v| v.as_str())
            {
                channel = Some(ch.to_string());
            }
            if effective_synth.is_none() {
                if let Some(sb) = val
                    .get("synthesizedBy")
                    .or_else(|| val.get("synth_by"))
                    .and_then(|v| v.as_str())
                {
                    effective_synth = Some(sb.to_string());
                }
            }
            if effective_reg.is_none() {
                if let Some(reg) = val
                    .get("registeredAt")
                    .or_else(|| val.get("registered_at"))
                    .and_then(|v| v.as_str())
                {
                    effective_reg = Some(reg.to_string());
                }
            }
        }
    }
    EdgeAnnotation {
        synth_by: effective_synth,
        guard,
        channel,
        registered_at: effective_reg,
        metadata_json,
    }
}

/// Hop label of a whole contract group, with `(drift)` when its two sides disagree.
///
/// A drifted pair has no CSR edge, so every flow that crosses one gets its label here.
fn contract_group_hop_label(group: &ContractGroup) -> String {
    let label = format_contract_hop_label(group.contract_type, &group.key);
    if group.status == ContractStatus::Drift {
        format!("{label} (drift)")
    } else {
        label
    }
}

/// Format a concise cross-tier contract hop label (e.g. `cross-tier HTTP POST /api/x`,
/// `cross-tier Topic notification.read`, `cross-tier gRPC Auth.Verify`).
pub(crate) fn format_contract_hop_label(ctype: ContractKind, key: &str) -> String {
    let trimmed = key.trim();
    match ctype {
        ContractKind::Http => {
            if let Some((verb, path)) = split_http_method_and_path(trimmed) {
                if verb == "ANY" {
                    format!("cross-tier HTTP {path}")
                } else {
                    format!("cross-tier HTTP {verb} {path}")
                }
            } else {
                let clean = trimmed.strip_prefix("http::").unwrap_or(trimmed);
                format!("cross-tier HTTP {clean}")
            }
        }
        ContractKind::Grpc => {
            let clean = trimmed
                .strip_prefix("grpc::")
                .unwrap_or(trimmed)
                .replace("::", ".");
            format!("cross-tier gRPC {clean}")
        }
        ContractKind::GraphQl => {
            let clean = trimmed
                .strip_prefix("graphql::")
                .or_else(|| trimmed.strip_prefix("graph_ql::"))
                .unwrap_or(trimmed)
                .replace("::", ".");
            format!("cross-tier GraphQL {clean}")
        }
        ContractKind::Ws => {
            let clean = trimmed
                .strip_prefix("ws::")
                .or_else(|| trimmed.strip_prefix("web_socket::"))
                .unwrap_or(trimmed);
            format!("cross-tier WS {clean}")
        }
        ContractKind::Topic => {
            let clean = trimmed.strip_prefix("topic::").unwrap_or(trimmed);
            format!("cross-tier Topic {clean}")
        }
        ContractKind::Temporal => {
            let clean = trimmed.strip_prefix("temporal::").unwrap_or(trimmed);
            format!("cross-tier Temporal {clean}")
        }
        ContractKind::Table => {
            let clean = trimmed.strip_prefix("table::").unwrap_or(trimmed);
            format!("cross-tier Table {clean}")
        }
        ContractKind::Migration => {
            let clean = trimmed
                .strip_prefix("migration::")
                .or_else(|| trimmed.strip_prefix("table::"))
                .unwrap_or(trimmed);
            format!("cross-tier Migration {clean}")
        }
        ContractKind::Env => {
            let clean = trimmed.strip_prefix("env::").unwrap_or(trimmed);
            format!("cross-tier Env {clean}")
        }
        ContractKind::OpenApi => {
            let clean = trimmed.strip_prefix("openapi::").unwrap_or(trimmed);
            format!("cross-tier OpenAPI {clean}")
        }
    }
}

pub(crate) fn split_http_method_and_path(key: &str) -> Option<(String, String)> {
    let trimmed = key.trim();
    if let Some(rest) = trimmed.strip_prefix("http::") {
        let (verb, path) = rest.split_once("::")?;
        return Some((verb.to_ascii_uppercase(), path.to_string()));
    }
    if let Some((verb, path)) = trimmed.split_once(' ') {
        let v = verb.to_ascii_uppercase();
        if matches!(
            v.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" | "ANY"
        ) && path.starts_with('/')
        {
            return Some((v, path.trim().to_string()));
        }
    }
    None
}

/// Start of the `drift_reason` of a group whose consumers use a method that no producer serves.
const METHOD_DRIFT_PREFIX: &str = "HTTP method drift";

/// True when the producers of `group` serve other methods than its key says.
pub(crate) fn is_method_drift(group: &ContractGroup) -> bool {
    group
        .drift_reason
        .as_deref()
        .is_some_and(|r| r.starts_with(METHOD_DRIFT_PREFIX))
}

/// Split a contract key (`table::orders`) into its kind and the rest. `None` for other text, such
/// as the Rust path `std::fs`.
fn split_contract_key(target: &str) -> Option<(ContractKind, &str)> {
    let (prefix, rest) = target.trim().split_once("::")?;
    let kind = match prefix {
        "graph_ql" => ContractKind::GraphQl,
        "web_socket" => ContractKind::Ws,
        other => other.parse().ok()?,
    };
    (!rest.is_empty()).then_some((kind, rest))
}

/// True for text that reads as a route or a contract key, not as a symbol: `/api/orders`,
/// `POST /api/orders`, `topic::orders.created`.
pub(crate) fn is_contract_shaped(target: &str) -> bool {
    let target = target.trim();
    target.starts_with('/')
        || split_contract_key(target).is_some()
        || split_http_method_and_path(target).is_some()
}

/// True when `target` names this contract group: a route or its path, a contract key, or the
/// name in such a key.
pub(crate) fn contract_group_matches(group: &ContractGroup, target: &str) -> bool {
    let is_table = |k| matches!(k, ContractKind::Table | ContractKind::Migration);
    let key = split_contract_key(target);
    if let Some((kind, _)) = key
        && kind != group.contract_type
        && !(is_table(kind) && is_table(group.contract_type))
    {
        return false;
    }
    match group.contract_type {
        ContractKind::Http | ContractKind::Ws | ContractKind::Grpc => route_matches(group, target),
        ContractKind::Table | ContractKind::Migration => same_table(
            &normalize_table_name(&group.key),
            &normalize_table_name(target),
        ),
        _ => {
            let name = split_contract_key(&group.key).map_or(group.key.as_str(), |(_, n)| n);
            name == key.map_or(target.trim(), |(_, n)| n)
        }
    }
}

/// Deterministic edge-kind preference when two paths reach the same peer at the same BFS depth.
/// Semantic usage edges beat re-export/import plumbing, and `Exports` beats `Imports`.
const fn blast_edge_kind_priority(kind: EdgeKind) -> u8 {
    match kind {
        EdgeKind::Calls => 0,
        EdgeKind::Overrides => 1,
        EdgeKind::Extends => 2,
        EdgeKind::Implements => 3,
        EdgeKind::Instantiates => 4,
        EdgeKind::References => 5,
        EdgeKind::TypeOf => 6,
        EdgeKind::Returns => 7,
        EdgeKind::Decorates => 8,
        EdgeKind::Exports => 9,
        EdgeKind::Imports => 10,
        EdgeKind::Contains => 11,
    }
}

/// Strip trailing `/` on non-root HTTP paths while preserving root `/` (`"/"`, `"http::get::/"`,
/// `"get /"`).
fn trim_non_root_trailing_slash(raw: &str) -> &str {
    if raw == "/" || raw.ends_with("::/") || raw.ends_with(" /") {
        raw
    } else {
        raw.trim_end_matches('/')
    }
}

/// True when `route` (`/api/orders`, `POST /api/orders`, `http::POST::/api/orders` or a
/// gRPC/WS key) names this contract group. Compares whole paths, never path suffixes.
pub(crate) fn route_matches(group: &ContractGroup, route: &str) -> bool {
    let norm = |raw: &str| {
        let normalized = normalize_contract_key(group.contract_type, raw).to_ascii_lowercase();
        trim_non_root_trailing_slash(&normalized).to_owned()
    };
    let key = norm(&group.key);
    let want = norm(route);
    if want.is_empty() {
        return false;
    }
    if key == want {
        return true;
    }
    if group.contract_type == ContractKind::Http {
        let Some((key_verb, key_path)) = split_http_method_and_path(&key) else {
            return false;
        };
        return match split_http_method_and_path(&want) {
            Some((verb, path)) => {
                path == key_path && (verb == key_verb || verb == "ANY" || key_verb == "ANY")
            }
            None => {
                if want == "/" {
                    key_path == "/"
                } else {
                    key_path.trim_start_matches('/') == want.trim_start_matches('/')
                }
            }
        };
    }
    key.strip_suffix(&want)
        .is_some_and(|head| head.ends_with([':', '/', '.', ' ']))
}

/// Strip a `table::` contract prefix and identifier quotes, lowercased.
pub(crate) fn normalize_table_name(raw: &str) -> String {
    raw.trim()
        .rsplit("::")
        .next()
        .unwrap_or(raw)
        .replace(['"', '`', '[', ']'], "")
        .to_ascii_lowercase()
}

/// `name` is one word that people write only for a symbol: `parseUrl`, `parse_url`, `utf8`.
fn is_plain_identifier(name: &str) -> bool {
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    name.len() >= 3
        && name.chars().all(is_word)
        && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && (is_identifier_shaped_token(name) || name.contains(|c: char| c.is_ascii_digit()))
}

/// True when two table names match, treating a missing schema (`orders` / `public.orders`)
/// as a wildcard.
pub(crate) fn same_table(a: &str, b: &str) -> bool {
    match (a.rsplit_once('.'), b.rsplit_once('.')) {
        (Some((_, leaf)), None) => leaf == b,
        (None, Some((_, leaf))) => leaf == a,
        _ => a == b,
    }
}

/// Contract consumer entry of a blast. A consumer of an undefined contract has no producer: its
/// file is empty and its line is 0.
fn impacted_consumer(
    group: &ContractGroup,
    cons: &ContractEndpoint,
    producer: Option<&ContractEndpoint>,
) -> ImpactedContractConsumer {
    ImpactedContractConsumer {
        contract_type: group.contract_type,
        key: group.key.clone(),
        consumer_file: cons.file_path.clone(),
        consumer_line: cons.line,
        consumer_nid: cons.nid,
        consumer_name: cons.symbol_name.clone(),
        producer_file: producer.map(|p| p.file_path.clone()).unwrap_or_default(),
        producer_line: producer.map_or(0, |p| p.line),
    }
}

fn same_contract(a: &ContractGroup, b: &ContractGroup) -> bool {
    a.contract_type == b.contract_type && a.key == b.key
}

/// True when a hop of `flows` crosses this contract.
pub(crate) fn contract_in_flows(group: &ContractGroup, flows: &[FlowPath]) -> bool {
    let label = contract_group_hop_label(group);
    let has = |eps: &[ContractEndpoint], nid| eps.iter().any(|ep| ep.nid == Some(nid));
    flows.iter().flat_map(|p| &p.hops).filter(|h| h.cross_tier).any(|h| {
        h.dynamic_label.as_deref() == Some(label.as_str())
            || [(h.from_nid, h.to_nid), (h.to_nid, h.from_nid)].iter().any(|&(user, def)| {
                has(&group.consumers, user)
                    && (has(&group.producers, def) || has(&group.schemas, def))
            })
    })
}

/// Place of a contract in the answer to `query`: `0` when the query names it or a flow crosses
/// it, `1` when a matched symbol is one of its sides, `2` when it only shares a file with one.
pub(crate) fn contract_relevance(
    group: &ContractGroup,
    query: &str,
    flows: &[FlowPath],
    matches: &[RankedMatch],
) -> u8 {
    if contract_in_flows(group, flows)
        || (is_contract_shaped(query) && contract_group_matches(group, query))
    {
        return 0;
    }
    let matched = group
        .producers
        .iter()
        .chain(&group.consumers)
        .chain(&group.schemas)
        .filter_map(|ep| ep.nid)
        .any(|nid| matches.iter().any(|m| m.detail.nid == nid));
    if matched { 1 } else { 2 }
}

fn impacted_symbol(
    detail: NodeDetail,
    distance: u8,
    via_edge_kind: EdgeKind,
    flags: EdgeFlags,
) -> ImpactedSymbol {
    ImpactedSymbol {
        nid: detail.nid,
        name: detail.name,
        qualified_name: detail.qualified_name,
        kind: detail.kind,
        file_path: detail.file_path,
        start_line: detail.start_line,
        end_line: detail.end_line,
        distance,
        via_edge_kind,
        observed: flags.contains(EdgeFlags::OBSERVED),
        cross_tier: flags.contains(EdgeFlags::CROSS_TIER),
        signature: None,
    }
}

fn sort_impacted(symbols: &mut [ImpactedSymbol]) {
    symbols.sort_by(|a, b| {
        a.distance
            .cmp(&b.distance)
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.start_line.cmp(&b.start_line))
    });
}

/// `ANY` stands for every method.
fn http_methods_match(a: &str, b: &str) -> bool {
    a == b || a == "ANY" || b == "ANY"
}

/// Produce a human-readable dynamic-dispatch label (`renders <Component>`,
/// `Next proxy, matcher ...`, `callback via ...`, `cross-tier HTTP POST /...`, etc.) plus
/// optional wiring site (`registeredAt`) from an edge's synthesis metadata.
fn describe_synthesized_hop(ann: &EdgeAnnotation) -> Option<(String, Option<String>)> {
    let by = ann.synth_by.as_deref()?;
    let val: Option<serde_json::Value> = ann
        .metadata_json
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok());
    let get_str = |k: &str| -> Option<String> {
        val.as_ref()
            .and_then(|v| v.get(k))
            .and_then(|v| v.as_str())
            .map(str::to_string)
    };
    let quoted = |k: &str, fallback: &str| -> String {
        get_str(k)
            .filter(|s| !s.is_empty())
            .map_or_else(|| fallback.to_string(), |s| format!("`{s}`"))
    };
    if by.starts_with("pano-contracts:")
        && let (Some(ct), Some(ck)) = (get_str("contract_type"), get_str("contract_key"))
        && let Ok(kind) = ct.parse::<ContractKind>()
    {
        return Some((
            format_contract_hop_label(kind, &ck),
            ann.registered_at.clone(),
        ));
    }
    let label = match by {
        "callback" => format!("callback via {}", quoted("via", "a registrar")),
        "tier-synthesizer" => match get_str("channel").as_deref() {
            Some("http") => {
                let method = get_str("method").unwrap_or_else(|| "GET".to_string());
                let href = get_str("href").unwrap_or_default();
                format!("cross-tier HTTP {method} {href}").trim().to_string()
            }
            Some("queue") => format!("cross-tier Topic {}", quoted("event", "a job")),
            Some("socket") => format!("cross-tier WS {}", quoted("event", "a message")),
            Some("event") => format!("cross-tier Topic {}", quoted("event", "an event")),
            Some(ch) => format!("cross-tier {ch}"),
            None => "cross-tier".to_string(),
        },
        "http-client" => {
            let method = get_str("method").unwrap_or_else(|| "GET".to_string());
            let href = get_str("href").unwrap_or_default();
            format!("cross-tier HTTP {method} {href}").trim().to_string()
        }
        "queue-job" => format!("cross-tier Topic {}", quoted("event", "a job")),
        "event-bus" => {
            let kind = if get_str("channel").as_deref() == Some("socket") {
                "cross-tier WS"
            } else {
                "cross-tier Topic"
            };
            format!("{kind} {}", quoted("event", "an event"))
        }
        "event-emitter" => format!("event {}", quoted("event", "an event")),
        "tauri-command" => format!("Tauri command {}", quoted("command", "a command")),
        "tauri-event" => format!("Tauri event {}", quoted("event", "an event")),
        "react-render" => "React re-render via setState".to_string(),
        "jsx-render" => match get_str("via") {
            Some(v) if !v.is_empty() => format!("renders <{v}>"),
            _ => "renders a child component".to_string(),
        },
        "vue-handler" => match get_str("event") {
            Some(ev) if !ev.is_empty() => format!("Vue @{ev} handler"),
            _ => "Vue template event handler".to_string(),
        },
        "interface-impl" => match get_str("promotedInto") {
            Some(p) if !p.is_empty() => format!("interface -> method promoted into {p}"),
            _ => "interface -> impl".to_string(),
        },
        "closure-collection" => format!("runs {} handlers", quoted("field", "a collection")),
        "fn-pointer-dispatch" => match get_str("via") {
            Some(v) if !v.is_empty() => format!("fn-pointer {v}"),
            _ => "fn-pointer".to_string(),
        },
        "goframe-route" => match get_str("route") {
            Some(r) if !r.is_empty() => format!("GoFrame route {r}"),
            _ => "GoFrame route".to_string(),
        },
        "next-proxy" => match get_str("matcher") {
            Some(m) if !m.is_empty() => format!("Next proxy, matcher `{m}`"),
            _ => "Next proxy, on every request".to_string(),
        },
        "const-alias" => format!("const alias of {}", quoted("via", "a function")),
        "cpp-template-argument" => format!(
            "template argument {} for {}",
            quoted("argument", "a class"),
            quoted("via", "a parameter")
        ),
        "go-func-field" => match get_str("via") {
            Some(v) if !v.is_empty() => {
                format!("func field {} (set from `{v}`)", quoted("field", "a func field"))
            }
            _ => format!("func field {}", quoted("field", "a func field")),
        },
        other => other.replace('-', " "),
    };
    Some((label, ann.registered_at.clone()))
}

/// Put the marker of a router prefix that the code does not state back into a normalized `key`. As
/// `{param}` it would read as a path parameter of the route.
fn show_unresolved_prefix(key: String, records: &[PersistedContract]) -> String {
    let marker = UNRESOLVED_PREFIX.trim_start_matches('/');
    let mut producers = records.iter().filter(|r| r.role == ContractRole::Producer).peekable();
    let Some(raw) = producers.peek().map(|r| r.key.trim()) else {
        return key;
    };
    if !producers.clone().all(|r| r.key.split('/').any(|seg| seg == marker)) {
        return key;
    }
    key.split('/')
        .zip(raw.split('/'))
        .map(|(seg, raw_seg)| if raw_seg == marker { marker } else { seg })
        .collect::<Vec<_>>()
        .join("/")
}

fn normalize_http_like_path_for_contract_key(raw_path: &str) -> String {
    let norm = pano_contracts::normalize_http_path(raw_path).norm_path;
    let unresolved = UNRESOLVED_PREFIX.trim_start_matches('/');
    let mut parts = Vec::new();
    for seg in norm.split('/') {
        if seg == unresolved {
            parts.push(seg);
        } else if seg.starts_with("{**") && seg.ends_with('}') {
            parts.push("{**param}");
        } else if seg.starts_with("{*") && seg.ends_with('}') {
            parts.push("{*param}");
        } else if seg.starts_with(':') || (seg.starts_with('{') && seg.ends_with('}')) {
            parts.push("{param}");
        } else {
            parts.push(seg);
        }
    }
    parts.join("/")
}

/// Normalize HTTP/RPC/SQL contract keys so `:id`, `{id}`, `[id]`, `[...slug]`, `<int:id>`, and
/// `{id:path}` templates group cleanly.
#[must_use]
pub fn normalize_contract_key(ctype: ContractKind, key: &str) -> String {
    let trimmed = key.trim();
    match ctype {
        ContractKind::Http => {
            if trimmed.starts_with("http::")
                && let Some((verb, path)) = split_http_method_and_path(trimmed)
            {
                return format!(
                    "http::{verb}::{}",
                    normalize_http_like_path_for_contract_key(&path)
                );
            }
            if let Some((verb, path)) = split_http_method_and_path(trimmed) {
                return format!(
                    "{verb} {}",
                    normalize_http_like_path_for_contract_key(&path)
                );
            }
            if trimmed.starts_with('/') {
                return normalize_http_like_path_for_contract_key(trimmed);
            }
            let unresolved = UNRESOLVED_PREFIX.trim_start_matches('/');
            let mut parts = Vec::new();
            for seg in trimmed.split('/') {
                if seg == unresolved {
                    parts.push(seg);
                } else if seg.starts_with("{**") && seg.ends_with('}') {
                    parts.push("{**param}");
                } else if seg.starts_with("{*") && seg.ends_with('}') {
                    parts.push("{*param}");
                } else if seg.starts_with(':') || (seg.starts_with('{') && seg.ends_with('}')) {
                    parts.push("{param}");
                } else {
                    parts.push(seg);
                }
            }
            parts.join("/")
        }
        ContractKind::Ws => {
            if let Some(rest) = trimmed.strip_prefix("ws::")
                && rest.starts_with('/')
            {
                return format!("ws::{}", normalize_http_like_path_for_contract_key(rest));
            }
            if let Some(rest) = trimmed.strip_prefix("web_socket::")
                && rest.starts_with('/')
            {
                return format!(
                    "web_socket::{}",
                    normalize_http_like_path_for_contract_key(rest)
                );
            }
            if trimmed.starts_with('/') {
                return normalize_http_like_path_for_contract_key(trimmed);
            }
            let unresolved = UNRESOLVED_PREFIX.trim_start_matches('/');
            let mut parts = Vec::new();
            for seg in trimmed.split('/') {
                if seg == unresolved {
                    parts.push(seg);
                } else if seg.starts_with("{**") && seg.ends_with('}') {
                    parts.push("{**param}");
                } else if seg.starts_with("{*") && seg.ends_with('}') {
                    parts.push("{*param}");
                } else if seg.starts_with(':') || (seg.starts_with('{') && seg.ends_with('}')) {
                    parts.push("{param}");
                } else {
                    parts.push(seg);
                }
            }
            parts.join("/")
        }
        ContractKind::Table | ContractKind::Migration => trimmed.to_ascii_lowercase(),
        _ => trimmed.to_string(),
    }
}

fn classify_contract_status(
    ctype: ContractKind,
    producers: &[ContractEndpoint],
    consumers: &[ContractEndpoint],
    schemas: &[ContractEndpoint],
    migrations: &[ContractEndpoint],
) -> (ContractStatus, Option<String>) {
    // Check ordered migrations for destructive drift (e.g. DROP TABLE / DROP COLUMN while consumers exist).
    if let Some(last_mig) = migrations.last() {
        let meta = last_mig
            .meta_json
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        if (meta.contains("drop_table") || meta.contains("drop_column") || meta.contains("dropped"))
            && !consumers.is_empty()
        {
            return (
                ContractStatus::Drift,
                Some(format!(
                    "destructive migration in {}:{} while {} consumer(s) still reference key",
                    last_mig.file_path,
                    last_mig.line,
                    consumers.len()
                )),
            );
        }
    }

    let has_def = !producers.is_empty() || !schemas.is_empty() || !migrations.is_empty();
    let has_use = !consumers.is_empty();

    match (has_def, has_use) {
        (true, true) => (ContractStatus::Matched, None),
        (true, false) => {
            // Standalone schema/migration with producers or just schema
            if !producers.is_empty() && !schemas.is_empty() {
                (ContractStatus::Matched, None)
            } else {
                (ContractStatus::Orphan, None)
            }
        }
        (false, true) => {
            if matches!(ctype, ContractKind::Env | ContractKind::Table) {
                (ContractStatus::Undef, None)
            } else {
                (ContractStatus::Orphan, None)
            }
        }
        (false, false) => (ContractStatus::Orphan, None),
    }
}

/// Deterministic Tarjan Strongly Connected Components over a directed `FileId` graph.
fn tarjan_scc(adj: &BTreeMap<FileId, BTreeSet<FileId>>) -> Vec<Vec<FileId>> {
    struct State<'a> {
        adj: &'a BTreeMap<FileId, BTreeSet<FileId>>,
        index: u32,
        indices: HashMap<FileId, u32>,
        lowlink: HashMap<FileId, u32>,
        stack: Vec<FileId>,
        on_stack: HashSet<FileId>,
        sccs: Vec<Vec<FileId>>,
    }

    fn strongconnect(v: FileId, st: &mut State<'_>) {
        st.indices.insert(v, st.index);
        st.lowlink.insert(v, st.index);
        st.index += 1;
        st.stack.push(v);
        st.on_stack.insert(v);

        if let Some(neighbors) = st.adj.get(&v) {
            for &w in neighbors {
                if !st.indices.contains_key(&w) {
                    strongconnect(w, st);
                    let lw = st.lowlink[&w];
                    let lv = st.lowlink.get_mut(&v).unwrap();
                    if lw < *lv {
                        *lv = lw;
                    }
                } else if st.on_stack.contains(&w) {
                    let iw = st.indices[&w];
                    let lv = st.lowlink.get_mut(&v).unwrap();
                    if iw < *lv {
                        *lv = iw;
                    }
                }
            }
        }

        if st.lowlink[&v] == st.indices[&v] {
            let mut comp = Vec::new();
            while let Some(w) = st.stack.pop() {
                st.on_stack.remove(&w);
                comp.push(w);
                if w == v {
                    break;
                }
            }
            st.sccs.push(comp);
        }
    }

    let mut st = State {
        adj,
        index: 0,
        indices: HashMap::new(),
        lowlink: HashMap::new(),
        stack: Vec::new(),
        on_stack: HashSet::new(),
        sccs: Vec::new(),
    };
    for &v in adj.keys() {
        if !st.indices.contains_key(&v) {
            strongconnect(v, &mut st);
        }
    }
    st.sccs
}

/// Pure-Rust glob matcher supporting `*`, `**`, and `?`.
#[must_use]
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![vec![false; t.len() + 1]; p.len() + 1];
    dp[0][0] = true;
    for i in 1..=p.len() {
        if p[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=p.len() {
        for j in 1..=t.len() {
            if p[i - 1] == '*' {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            } else if p[i - 1] == '?' || p[i - 1] == t[j - 1] {
                dp[i][j] = dp[i - 1][j - 1];
            }
        }
    }
    dp[p.len()][t.len()]
}

#[must_use]
pub(crate) fn path_looks_like_test(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    lower.contains("/tests/")
        || lower.starts_with("tests/")
        || lower.contains("/__tests__/")
        || lower.starts_with("__tests__/")
        || lower.contains("/test/")
        || lower.starts_with("test/")
        || base.ends_with("_test.go")
        || base.ends_with("_test.rs")
        || base.ends_with("_test.py")
        || base.starts_with("test_")
        || base.contains(".test.")
        || base.contains(".spec.")
}

#[must_use]
pub(crate) fn path_looks_like_generated(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    lower.contains("/generated/")
        || lower.starts_with("generated/")
        || lower.contains("/vendor/")
        || lower.starts_with("vendor/")
        || lower.contains("/dist/")
        || base.ends_with(".pb.go")
        || base.ends_with(".pb.rs")
        || base.ends_with(".generated.ts")
        || base.ends_with(".g.dart")
        || base.ends_with(".min.js")
}

#[must_use]
pub(crate) fn file_looks_like_entrypoint(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    matches!(
        base,
        "main.rs"
            | "lib.rs"
            | "main.go"
            | "main.py"
            | "__main__.py"
            | "main.ts"
            | "main.tsx"
            | "main.js"
            | "main.jsx"
            | "mod.ts"
            | "index.ts"
            | "index.tsx"
            | "index.js"
            | "app.ts"
            | "app.tsx"
            | "server.ts"
            | "server.js"
            | "cli.ts"
            | "cli.js"
            | "build.rs"
    ) || lower.contains("/bin/")
        || lower.starts_with("bin/")
        || lower.contains("/cmd/")
        || lower.starts_with("cmd/")
}

#[must_use]
pub(crate) fn is_pascal_case(token: &str) -> bool {
    let mut chars = token.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_uppercase()
        && chars.any(|c| c.is_ascii_lowercase())
        && !token.contains('/')
        && !token.contains('.')
}

#[must_use]
pub(crate) fn split_identifier_segments(ident: &str) -> Vec<String> {
    let mut segs = split_identifier_words_ordered(ident);
    segs.sort();
    segs.dedup();
    segs
}

fn is_file_like_token(tok: &str) -> bool {
    if tok.starts_with('/') {
        // Leading `/` usually denotes an HTTP route (`/api/v1/users`) rather than a repo-relative file path.
        return false;
    }
    if tok.contains('/') {
        return true;
    }
    let Some((_, ext)) = tok.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "rs" | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "go"
            | "py"
            | "java"
            | "kt"
            | "kts"
            | "rb"
            | "php"
            | "c"
            | "h"
            | "cc"
            | "cpp"
            | "cxx"
            | "hpp"
            | "hh"
            | "cs"
            | "swift"
            | "scala"
            | "lua"
            | "dart"
            | "ex"
            | "exs"
            | "erl"
            | "hrl"
            | "sol"
            | "tf"
            | "nix"
            | "sql"
            | "proto"
            | "graphql"
            | "gql"
            | "vue"
            | "svelte"
            | "toml"
            | "yaml"
            | "yml"
            | "json"
            | "md"
            | "sh"
            | "pas"
            | "dfm"
            | "vb"
            | "m"
            | "mm"
            | "cob"
            | "cbl"
            | "cfc"
            | "cfm"
            | "cfs"
            | "r"
    )
}

const fn is_definition_kind(kind: NodeKind) -> bool {
    matches!(
        kind,
        NodeKind::Class
            | NodeKind::Struct
            | NodeKind::Interface
            | NodeKind::Trait
            | NodeKind::Protocol
            | NodeKind::Function
            | NodeKind::Method
            | NodeKind::Route
            | NodeKind::Component
            | NodeKind::Enum
            | NodeKind::TypeAlias
            | NodeKind::Union
            | NodeKind::Module
            | NodeKind::Namespace
    )
}

/// Ranking points a candidate earns when a query word matches its file path.
const fn path_match_points(m: PathMatch) -> i32 {
    match m {
        PathMatch::Stem => 56,
        PathMatch::BasenameWord => 28,
        PathMatch::StemPrefix => 24,
        PathMatch::ImmediateDir => 24,
        PathMatch::Dir => 12,
    }
}

/// Kinds that own members (types, modules, and module-level objects).
const fn is_container_kind(kind: NodeKind) -> bool {
    matches!(
        kind,
        NodeKind::Class
            | NodeKind::Struct
            | NodeKind::Interface
            | NodeKind::Trait
            | NodeKind::Protocol
            | NodeKind::Enum
            | NodeKind::Module
            | NodeKind::Namespace
            | NodeKind::Component
            | NodeKind::TypeAlias
            | NodeKind::Union
    )
}

/// The last owner segment of a qualified name (`Engine::ServeHTTP` -> `Engine`,
/// `a.b.Router.add` -> `Router`), or `None` for top-level names.
fn qualified_owner_leaf(qualified_name: &str) -> Option<String> {
    let prefix = qualified_name
        .rsplit_once("::")
        .map(|(p, _)| p)
        .or_else(|| qualified_name.rsplit_once('.').map(|(p, _)| p))?;
    let leaf = prefix
        .rsplit("::")
        .next()
        .unwrap_or(prefix)
        .rsplit('.')
        .next()
        .unwrap_or(prefix);
    if leaf.is_empty() {
        None
    } else {
        Some(leaf.to_string())
    }
}

const fn kind_ranking_multiplier(kind: NodeKind) -> f64 {
    match kind {
        NodeKind::Class
        | NodeKind::Struct
        | NodeKind::Interface
        | NodeKind::Trait
        | NodeKind::Protocol
        | NodeKind::Function
        | NodeKind::Method
        | NodeKind::Route
        | NodeKind::Component
        | NodeKind::Enum
        | NodeKind::TypeAlias
        | NodeKind::Union
        | NodeKind::Module
        | NodeKind::Namespace => 1.25,
        NodeKind::Field
        | NodeKind::Property
        | NodeKind::Constant
        | NodeKind::Variable
        | NodeKind::EnumMember => 1.0,
        NodeKind::File => 0.35,
        NodeKind::Import | NodeKind::Export | NodeKind::Parameter => 0.15,
    }
}

/// True for inline test symbols inside production files (e.g. Rust `mod tests { fn ... }`).
fn is_inline_test_symbol(qualified_name: &str) -> bool {
    let q = qualified_name.to_ascii_lowercase();
    q.contains("::tests::")
        || q.contains("::test::")
        || q.starts_with("tests::")
        || q.contains(".tests.")
}

fn path_is_non_core(rel_path: &str) -> bool {
    let p = rel_path.to_ascii_lowercase();
    for seg in p.split('/') {
        if matches!(
            seg,
            "docs_src"
                | "docs"
                | "examples"
                | "example"
                | "tutorials"
                | "tutorial"
                | "fixtures"
                | "fixture"
                | "testdata"
                | "benchmarks"
                | "benchmark"
                | "bench"
                | "migrations"
        ) {
            return true;
        }
    }
    false
}

fn is_non_core_query_token(tok: &str) -> bool {
    let low = tok.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "docs"
            | "doc"
            | "docs_src"
            | "example"
            | "examples"
            | "tutorial"
            | "tutorials"
            | "fixture"
            | "fixtures"
            | "testdata"
            | "benchmark"
            | "benchmarks"
            | "migration"
            | "migrations"
    )
}

fn is_core_source_path(rel_path: &str) -> bool {
    let p = rel_path.to_ascii_lowercase();
    if p.starts_with("src/")
        || p.starts_with("pkg/")
        || p.starts_with("internal/")
        || p.starts_with("lib/")
        || p.starts_with("app/")
        || p.starts_with("crates/")
        || p.contains("/src/")
        || p.contains("/lib/")
    {
        return true;
    }
    // Top-level library package files (e.g. `fastapi/applications.py`, `gin.go`, `flask/app.py`).
    let depth = p.matches('/').count();
    depth <= 2 && !p.starts_with("scripts/") && !p.starts_with("tools/")
}

#[must_use]
pub(crate) fn normalize_rel_path(path: &str) -> String {
    path.trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

pub(crate) fn estimate_arity_from_signature(sig: &str) -> u8 {
    let Some(open) = sig.find('(') else {
        return 255;
    };
    let rest = &sig[open + 1..];
    let mut depth = 0i32;
    let mut end_idx = rest.len();
    for (i, ch) in rest.char_indices() {
        match ch {
            '(' | '<' | '[' | '{' => depth += 1,
            ')' => {
                if depth == 0 {
                    end_idx = i;
                    break;
                }
                depth -= 1;
            }
            '>' | ']' | '}' => depth = (depth - 1).max(0),
            _ => {}
        }
    }
    let inside = rest[..end_idx].trim();
    if inside.is_empty() {
        return 0;
    }
    // Split top-level commas
    let mut params = Vec::new();
    let mut start = 0;
    let mut nested = 0i32;
    for (i, ch) in inside.char_indices() {
        match ch {
            '(' | '<' | '[' | '{' => nested += 1,
            ')' | '>' | ']' | '}' => nested = (nested - 1).max(0),
            ',' if nested == 0 => {
                params.push(inside[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    let last = inside[start..].trim();
    if !last.is_empty() {
        params.push(last);
    }
    let count = params
        .into_iter()
        .filter(|p| {
            let clean = p.trim();
            !clean.is_empty()
                && !matches!(
                    clean,
                    "self" | "&self" | "&mut self" | "mut self" | "this" | "cls" | "*" | "/"
                )
                && !clean.starts_with("self:")
        })
        .count();
    count.min(254) as u8
}

fn sanitize_fts_query(raw: &str) -> String {
    let tokens: Vec<String> = raw
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|s| !s.is_empty())
        .map(|s| format!("\"{s}\""))
        .collect();
    tokens.join(" ")
}

fn extract_literal_snippet(needle: &str, literals: &str, body: &str) -> String {
    let lower = needle.to_ascii_lowercase();
    for src in [literals, body] {
        for part in src.split_whitespace() {
            if part.to_ascii_lowercase().contains(&lower) {
                return part.to_string();
            }
        }
    }
    needle.to_string()
}

fn run_git_lines(repo_root: &Path, args: &[&str]) -> Option<Vec<String>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Some(
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(ToString::to_string)
            .collect(),
    )
}

fn language_code_to_name(code: u8) -> &'static str {
    if code == 0 {
        return "unknown";
    }
    if code >= 1 && (code as usize) <= pano_grammars::ALL_LANGUAGES.len() {
        return pano_grammars::ALL_LANGUAGES[(code - 1) as usize].as_str();
    }
    if code >= 64 && ((code - 64) as usize) < pano_grammars::ALL_DOC_FORMATS.len() {
        return pano_grammars::ALL_DOC_FORMATS[(code - 64) as usize].as_str();
    }
    match code {
        128 => "sql",
        129 => "dotenv",
        130 => "proto",
        131 => "graphql",
        132 => "xml",
        _ => "unknown",
    }
}

// Keep unused imports clean for helper re-exports
#[allow(dead_code)]
fn _assert_types_reachable(_: Reverse<usize>, _: TestEvidence) {}
