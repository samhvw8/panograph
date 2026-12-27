//! Synchronous query engine, 14-predicate Selector Algebra, 4-tier Body-First knapsack,
//! 18-bucket dead-code & orphan-file hygiene, `<10 ms` virtual pre-edit simulator,
//! passive coverage/TIA importer, and Phase 0 diagnostics facade (`pano-query`).
//!
//! Strictly zero `tokio`, `hyper`, or `axum` dependencies.

#![deny(clippy::all)]

pub mod bm25f;
pub mod ppr;
pub mod config_loader;
pub mod diagnostics;
pub mod engine;
pub mod hygiene;
pub mod knapsack;
pub mod observed;
mod parallel;
pub mod rank_signals;
pub mod selector;
pub mod simulate;

use thiserror::Error;

pub use bm25f::{
    Bm25fCorpusStats, Bm25fDocument, Bm25fParams, Bm25fScore, DEFAULT_BM25F_K1, FileKind,
    MAX_TOKEN_LEN, PreparedQuery, QueryClass, RoninVocab, classify_query, compute_max_idf,
    doc_light_stem, doc_stem_enabled, lex_code_tokens, sanitize_fts5_term, score_documents,
    split_identifier_deterministic, strip_pr_issue_boilerplate,
};
pub use config_loader::{
    LoadedConfig, default_user_config_path, load_effective_config, load_env_overrides,
};
pub use diagnostics::{
    CliIgnoreOptions, GraphHeaderStats, IndexState, LegacyCodegraphStatus, PanographIndexStatus,
    StatusReport, WhyIgnoredReport, WorktreeReport, status_report, why_ignored_report,
    worktree_report,
};
pub use engine::{
    BlastResult, ContractEndpoint, ContractGroup, ContractQuery, ContractStatus, ContractsReport,
    DynamicBoundary, EdgeAnnotation, EngineOpenOptions, FileEntry, FindOptions, FindResult,
    FlowHop, FlowOptions, FlowPath, FlowResult, ImpactedContractConsumer, ImpactedSymbol,
    ImportCycle, LiteralHit, MapFileNode, MapPackageNode, MapResult, NodeDetail,
    ObservedEdgeInfo, PackageEntry, PersistedContract, QueryEngine, RankedMatch,
    SelectorEvalResult, TypeHierarchyResult, TypeRelation, UnresolvedRefInfo, glob_match,
    normalize_contract_key,
};
pub use hygiene::{
    DeadCodeReport, DeadSymbol, ExclusionBucket, OrphanFile, UnreachableFilesReport,
    analyze_dead_code, find_unreachable_files,
};
pub use knapsack::{
    CALLSITE_CONTEXT_LINES, CALLSITE_SLICE_THRESHOLD, DEFAULT_MAX_CHARS, KnapsackOptions,
    KnapsackOutput, PathLegend, SeenSession, TtyStyle, WireFormat, pack_find_result,
};
pub use observed::{
    AffectedTest, CoverageFormat, ImportCoverageReport, OBSERVED_SOURCE_COVERAGE_PY,
    OBSERVED_SOURCE_GO_COVER, OBSERVED_SOURCE_LCOV, OBSERVED_SOURCE_V8, TestEvidence, TiaReport,
    detect_coverage_format, import_coverage_into_db, parse_coverage_to_observed_edges,
    tia_for_diff, tia_for_symbols,
};
pub use ppr::{
    DEFAULT_PPR_ALPHA, DEFAULT_PPR_ITERATIONS, DEFAULT_RRF_K, PprConfig, PprScore,
    compute_anchor_ppr, max_idf_rrf_fuse, max_idf_rrf_weights, read_ppr_alpha,
    structural_edge_weight,
};
pub use selector::{
    ByteSpan, ContractFilterToken, ContractStatusFilter, DeadMode, MAX_TRAVERSAL_DEPTH,
    ObservedSourceFilter, OrphanMode, Predicate, SelectorError, SelectorExpr, TraversalDir,
    VALID_PREDICATES, classify_bare_token, parse_selector, parse_selector_lenient,
    sanitize_nl_to_bare_bag,
};
pub use simulate::{
    BreakSeverity, BrokenCaller, DriftedContract, NameCollision, SimulationReport, VirtualEdit,
    simulate_edit,
};

/// Output schema version for `--json` CLI responses.
pub const CLI_JSON_VERSION: u32 = 1;

/// Errors surfaced by the synchronous `pano-query` facade.
#[derive(Debug, Error)]
pub enum QueryError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Config(#[from] pano_core::ConfigError),

    #[error(transparent)]
    Workspace(#[from] pano_workspace::WorkspaceError),

    #[error(transparent)]
    Storage(#[from] pano_storage::StorageError),

    #[error(transparent)]
    Selector(#[from] SelectorError),

    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("Repository '{repo_root}' is not initialized for Panograph yet (no .panograph/ or .codegraph/ found). Ask the user to run 'pano init' ('pano index') in that directory.")]
    NotIndexed { repo_root: String },

    #[error("invalid coverage artifact: {0}")]
    InvalidCoverage(String),

    #[error("invalid environment variable {name}='{value}' (expected {expected})")]
    InvalidEnvVar {
        name: String,
        value: String,
        expected: String,
    },

    #[error("path '{path}' is outside repository root '{repo_root}'")]
    PathOutsideRepo { path: String, repo_root: String },

    #[error("target path cannot be empty")]
    EmptyTargetPath,
}

/// Convenience result alias for `pano-query`.
pub type Result<T> = std::result::Result<T, QueryError>;

pub mod topology;
pub use topology::{
    ArticulationPoint, BridgeReport, ChokepointNode, ChokepointReport, CommunityCluster,
    CommunityReport, DEFAULT_LEIDEN_GAMMA, DominatorTree, FileTopologyGraph, MAX_LEIDEN_GAMMA,
    MIN_LEIDEN_GAMMA, adjusted_rand_index, clamp_leiden_gamma, compute_dominators, detect_bridges,
    detect_bridges_on_graph, detect_chokepoints, detect_chokepoints_on_graph, detect_communities,
    detect_communities_on_graph, dir_ground_truth_label, mojofm, validate_leiden_gamma,
};
