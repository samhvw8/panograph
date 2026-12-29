//! Orthogonal 3-tool MCP JSON-RPC 2.0 core (`pano_query`, `pano_impact`, `pano_audit`)
//! and bounded multi-repo LRU `QueryEngine` pool (`pano-mcp::protocol`).
//!
//! Enforces the anti-abandonment error invariant: recoverable states (unindexed repo,
//! missing symbol, invalid selector, read-only dir) ALWAYS return `isError: false` with
//! actionable guidance; `isError: true` is reserved strictly for `E302` path/security
//! refusals and unexpected internal panics.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use pano_core::config::DEFAULT_DAEMON_MAX_REPOS;
use pano_core::{
    CliOverrides, ContractKind, EffectiveConfig, EnvOverrides, Freshness, FreshnessMode,
    PanoEnvelope, TELEMETRY_SCHEMA_VERSION, TelemetryEvent, extract_query_predicates,
    repo_telemetry_tag, scrub_telemetry_query, validate_repo_rel_path,
};
use pano_query::{
    BlastResult, BridgeReport, ChokepointReport, CommunityReport, ContractQuery, ContractStatus,
    ContractsReport, DEFAULT_LEIDEN_GAMMA, DEFAULT_MAX_CHARS, DeadCodeReport, DeadMode,
    FindOptions, FindResult, FlowOptions, FlowResult, IndexState, KnapsackOptions, MapResult,
    OrphanMode, QueryEngine, QueryError, SeenSession, SimulationReport, StatusReport, TiaReport,
    UnreachableFilesReport, VirtualEdit, WireFormat, analyze_dead_code, detect_bridges,
    detect_chokepoints, detect_communities, detect_coverage_format, find_unreachable_files,
    import_coverage_into_db, load_effective_config, normalize_contract_key, pack_find_result,
    parse_selector, simulate_edit, status_report, tia_for_diff, tia_for_symbols,
    validate_leiden_gamma,
};
use pano_query::engine::{NO_PATH_PREFIX, SYNTAX_WARNING_PREFIX};
use pano_query::knapsack::ReadHint;
use pano_resolve::{
    SyncMode, SyncOptions, has_unsynced_changes, sync_project,
    sync_worktree_overlay_prefix_with_options,
};
use pano_storage::manifest::{CURRENT_MANIFEST_FILE, CurrentManifest, WORKTREE_MANIFEST_FILE, WorktreeManifest};
use pano_storage::{StorageError, TelemetryBatcher, now_unix_secs, open_db_rw};
use pano_workspace::{ResolvedIndex, resolve_index_root};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{MCP_SCHEMA_VERSION, McpError, McpResult};

/// MCP JSON-RPC protocol version advertised in `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Session id shared by every stateless `/v1/query` caller.
pub(crate) const REMOTE_SESSION_ID: &str = "v1-remote";

/// Default `pano_impact` traversal depth. Same as `pano blast --depth`.
const DEFAULT_IMPACT_DEPTH: u8 = 3;

/// Concise (`< 1.1 KB`) `initialize` instructions covering the 3 orthogonal tools,
/// line-numbered edit-safe output, and OpenCode `<server>_<tool>` naming.
pub const SERVER_INSTRUCTIONS: &str = "\
Panograph provides 3 orthogonal read-only code-graph tools:\n\
1. pano_query (PRIMARY): retrieve symbols, flows (A ~> B), edit-safe line-numbered source bodies, and repo maps. Pass `epoch=N` of your last `PANO:` line to compress unchanged bodies to @seen refs.\n\
2. pano_impact (PRE-EDIT): blast radius (`blast`), <10ms virtual refactor simulation (`simulate`), and affected tests (`tests`).\n\
3. pano_audit (HYGIENE): `dead_code`, `unreachable_files`, persisted `contracts`, `cycles`, topology (`communities`, `chokepoints`, `bridges`), and index `health`.\n\
Umbrella polyrepos default to querying all nested repos (caller repo boosted); pass `scope=\"repo:<name|glob|.>\"` to narrow (`repo:*` for all).\n\
Notes: OpenCode prefixes `<server>_<tool>` (keep `codemode: false`). Never run `pano index` unless asked; recoverable states return `isError: false`.";

/// Standard JSON-RPC 2.0 request envelope.
#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcRequest {
    #[serde(default = "default_jsonrpc")]
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
}

fn default_jsonrpc() -> String {
    "2.0".to_string()
}

/// Standard JSON-RPC 2.0 error object.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Standard JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    #[must_use]
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    #[must_use]
    pub fn err(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

/// MCP `tools/call` content block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContentBlock {
    #[serde(rename = "type")]
    pub kind: String,
    pub text: String,
}

/// MCP `tools/call` structured response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCallResult {
    pub content: Vec<ContentBlock>,
    #[serde(rename = "isError")]
    pub is_error: bool,
}

impl ToolCallResult {
    #[must_use]
    pub fn success(text: impl Into<String>) -> Self {
        Self {
            content: vec![ContentBlock {
                kind: "text".to_string(),
                text: text.into(),
            }],
            is_error: false,
        }
    }

    /// Recoverable error/guidance returned with `isError: false` per anti-abandonment invariant.
    #[must_use]
    pub fn recoverable(guidance: impl Into<String>) -> Self {
        Self::success(guidance)
    }

    /// Fatal security refusal (`E302`) or internal panic returned with `isError: true`.
    #[must_use]
    pub fn hard_error(message: impl Into<String>) -> Self {
        Self {
            content: vec![ContentBlock {
                kind: "text".to_string(),
                text: message.into(),
            }],
            is_error: true,
        }
    }
}

/// Configuration for [`McpServerState`].
#[derive(Debug, Clone)]
pub struct McpServerOptions {
    /// Default repository root when `project_path` is omitted from tool calls.
    pub default_repo_root: Option<PathBuf>,
    /// Maximum cached `QueryEngine` instances in the multi-repo LRU pool (default `8`).
    pub max_repos: usize,
    /// When true, transparently runs `pano_resolve::sync_project` on dirty indexed repos.
    pub auto_sync: bool,
    /// Effective configuration used for auto-sync and `health` diagnostics.
    pub effective_config: EffectiveConfig,
}

impl Default for McpServerOptions {
    fn default() -> Self {
        let effective_config = EffectiveConfig::resolve(
            &pano_core::UserConfig::default(),
            None,
            &EnvOverrides::default(),
            &CliOverrides::default(),
        )
        .expect("default EffectiveConfig must resolve");
        Self {
            default_repo_root: std::env::current_dir().ok(),
            max_repos: DEFAULT_DAEMON_MAX_REPOS,
            auto_sync: true,
            effective_config,
        }
    }
}

/// Most `@seen` tables kept at once. The least recently used one is dropped first, and its
/// caller then gets full bodies again.
const MAX_SEEN_SESSIONS: usize = 128;

/// What the `epoch` argument of `pano_query` asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum EpochArg {
    /// No `epoch`: the first turn of a conversation.
    Fresh,
    /// The `epoch=N` token of an earlier `PANO:` line.
    Chain(u64),
    /// A session name that the caller chose.
    Named(String),
}

/// The `@seen` table of one conversation.
struct TrackedSession {
    seen: SeenSession,
    last_used: u64,
}

/// Outcome of [`RepoPool::with_conversation`].
struct ConversationTurn<R> {
    result: R,
    /// Token for the `PANO:` line. The caller passes it back on the next turn.
    token: String,
    /// The caller passed a numeric `epoch` that this server does not know.
    unknown_epoch: Option<u64>,
}

struct CachedRepo {
    engine: Arc<Mutex<QueryEngine>>,
    manifest_epoch: u64,
    manifest_delta_seq: u32,
    last_used: u64,
}

/// Shared `QueryEngine` handle together with freshness metadata and non-fatal warnings.
pub type AcquiredRepo = (Arc<Mutex<QueryEngine>>, Freshness, Vec<String>);

/// Bounded multi-repo LRU cache sharing one `QueryEngine` (`Arc<Mmap>`) per repo.
pub struct RepoPool {
    max_repos: usize,
    auto_sync: bool,
    default_config: EffectiveConfig,
    tick: AtomicU64,
    entries: Mutex<HashMap<PathBuf, CachedRepo>>,
    seen_sessions: Mutex<HashMap<String, TrackedSession>>,
    /// Sessions already warned once about querying a legacy read-only `.codegraph/` repo.
    legacy_warned: Mutex<HashSet<String>>,
    /// Last conversation id handed out. One counter for all repos and sessions, so a token never
    /// names a conversation of another repo.
    last_chain_id: AtomicU64,
}

impl RepoPool {
    #[must_use]
    pub fn new(max_repos: usize, auto_sync: bool, default_config: EffectiveConfig) -> Self {
        Self {
            max_repos: max_repos.max(1),
            auto_sync,
            default_config,
            tick: AtomicU64::new(1),
            entries: Mutex::new(HashMap::new()),
            seen_sessions: Mutex::new(HashMap::new()),
            legacy_warned: Mutex::new(HashSet::new()),
            last_chain_id: AtomicU64::new(0),
        }
    }

    fn maybe_push_legacy_turn1_warning(
        &self,
        session_id: &str,
        repo_root: &Path,
        freshness: &Freshness,
        warnings: &mut Vec<String>,
    ) {
        if !freshness.legacy_compat {
            return;
        }
        let canonical = std::fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
        let key = format!("{session_id}::{}", canonical.display());
        let mut guard = self.legacy_warned.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 256 && !guard.contains(&key) {
            guard.clear();
        }
        if guard.insert(key) {
            warnings.push(
                "answering from legacy read-only .codegraph/ index (edits do not auto-sync); ask the user before running 'pano init' or 'pano migrate' to upgrade to .panograph/."
                    .to_string(),
            );
        }
    }

    /// Return the list of currently cached repository root paths.
    #[must_use]
    pub fn active_repos(&self) -> Vec<String> {
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<String> = guard
            .keys()
            .map(|p| p.display().to_string())
            .collect();
        out.sort();
        out
    }

    /// Invalidate a cached repository so the next query reloads the latest `mmap` snapshot.
    pub fn invalidate(&self, repo_root: &Path) {
        let key = std::fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&key);
    }

    /// Acquire or open the shared `QueryEngine` for `repo_root`, optionally syncing dirty files.
    /// Keys umbrella children by `umbrella_root` so 20 sibling repos reuse one `QueryEngine`.
    pub fn acquire(&self, repo_root: &Path) -> McpResult<AcquiredRepo> {
        let resolved = resolve_index_root(repo_root).ok();
        let canonical = resolved
            .as_ref()
            .map(|r| r.index_root().to_path_buf())
            .unwrap_or_else(|| {
                std::fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf())
            });
        let mut warnings = Vec::new();
        let mut sync_freshness: Option<Freshness> = None;

        // Auto-sync ONLY when an existing `.panograph/current.manifest` + `panograph.db` exist
        // (or a linked worktree whose main/umbrella root has `.panograph/current.manifest`).
        // Never auto-index an unindexed repo (indexing is explicitly user-initiated).
        let pano_dir = canonical.join(".panograph");
        let manifest_path = pano_dir.join(CURRENT_MANIFEST_FILE);
        let wt_manifest_path = pano_dir.join(WORKTREE_MANIFEST_FILE);
        let db_path = pano_dir.join("panograph.db");
        let wt_overlay_target = resolved.as_ref().and_then(|r| match r {
            ResolvedIndex::WorktreeOverlay {
                wt_root,
                base_root,
                base_prefix,
                ..
            } if base_root
                .join(".panograph")
                .join(CURRENT_MANIFEST_FILE)
                .is_file() =>
            {
                Some((wt_root.clone(), base_root.clone(), base_prefix.clone()))
            }
            _ => None,
        });
        if self.auto_sync {
            if let Some((wt_root, base_root, base_prefix)) = &wt_overlay_target {
                let eff = load_effective_config(
                    Some(wt_root),
                    &EnvOverrides::default(),
                    &CliOverrides::default(),
                )
                .map(|l| l.effective)
                .unwrap_or_else(|_| self.default_config.clone());
                match sync_worktree_overlay_prefix_with_options(
                    wt_root,
                    base_root,
                    base_prefix.as_deref(),
                    &eff,
                    Some(std::time::Duration::from_millis(200)),
                ) {
                    Ok(report) => {
                        let dirty = (report.changed_files + report.deleted_files) as u32;
                        if dirty > 0 {
                            sync_freshness = Some(Freshness {
                                mode: FreshnessMode::Synced,
                                sync_ms: report.elapsed_ms as f64,
                                dirty_files_synced: dirty,
                                read_only: false,
                                legacy_compat: false,
                                worktree_overlay: true,
                            });
                        }
                    }
                    Err(pano_resolve::ResolveError::Storage(StorageError::LockHeld { .. })) => {
                        warnings.push(
                            "write.lock is held by another pano process; serving latest committed snapshot without blocking"
                                .to_string(),
                        );
                        sync_freshness = Some(Freshness {
                            mode: FreshnessMode::NotSynced,
                            worktree_overlay: true,
                            ..Freshness::default()
                        });
                    }
                    Err(ref err) if is_read_only_resolve_err(err) => {
                        if has_unsynced_changes(&canonical, &eff).unwrap_or(false) {
                            warnings.push(
                                "index is read-only with unsynced workspace changes; serving committed snapshot (read_only)"
                                    .to_string(),
                            );
                        }
                        sync_freshness = Some(Freshness {
                            mode: FreshnessMode::ReadOnly,
                            read_only: true,
                            worktree_overlay: true,
                            ..Freshness::default()
                        });
                    }
                    Err(err) => {
                        warnings.push(format!(
                            "auto-sync failed ({err}); answering from stale index"
                        ));
                        sync_freshness = Some(Freshness {
                            mode: FreshnessMode::NotSynced,
                            worktree_overlay: true,
                            ..Freshness::default()
                        });
                    }
                }
            } else if manifest_path.is_file() && db_path.is_file() {
                let eff = load_effective_config(
                    Some(&canonical),
                    &EnvOverrides::default(),
                    &CliOverrides::default(),
                )
                .map(|l| l.effective)
                .unwrap_or_else(|_| self.default_config.clone());

                let sync_opts = SyncOptions {
                    lock_timeout: Some(std::time::Duration::from_millis(200)),
                    ..SyncOptions::default()
                };
                match sync_project(&canonical, &eff, &sync_opts) {
                    Ok(report) => {
                        if matches!(
                            report.mode,
                            SyncMode::IncrementalDelta
                                | SyncMode::Compacted
                                | SyncMode::FullIndexFallback
                        ) {
                            sync_freshness = Some(Freshness {
                                mode: FreshnessMode::Synced,
                                sync_ms: report.elapsed_ms as f64,
                                dirty_files_synced: (report.added_files
                                    + report.modified_files
                                    + report.deleted_files)
                                    as u32,
                                read_only: false,
                                legacy_compat: false,
                                worktree_overlay: false,
                            });
                        }
                    }
                    Err(pano_resolve::ResolveError::Storage(StorageError::LockHeld { .. })) => {
                        warnings.push(
                            "write.lock is held by another pano process; serving latest committed snapshot without blocking"
                                .to_string(),
                        );
                        sync_freshness = Some(Freshness {
                            mode: FreshnessMode::NotSynced,
                            ..Freshness::default()
                        });
                    }
                    Err(ref err) if is_read_only_resolve_err(err) => {
                        if has_unsynced_changes(&canonical, &eff).unwrap_or(false) {
                            warnings.push(
                                "index is read-only with unsynced workspace changes; serving committed snapshot (read_only)"
                                    .to_string(),
                            );
                        }
                        sync_freshness = Some(Freshness {
                            mode: FreshnessMode::ReadOnly,
                            read_only: true,
                            ..Freshness::default()
                        });
                    }
                    Err(err) => {
                        warnings.push(format!(
                            "auto-sync failed ({err}); answering from stale index"
                        ));
                        sync_freshness = Some(Freshness {
                            mode: FreshnessMode::NotSynced,
                            ..Freshness::default()
                        });
                    }
                }
            }
        }

        let (disk_epoch, disk_delta_seq) = read_manifest_marker(&manifest_path, &wt_manifest_path);
        let now_tick = self.tick.fetch_add(1, Ordering::Relaxed);

        {
            let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.get_mut(&canonical) {
                if entry.manifest_epoch == disk_epoch && entry.manifest_delta_seq == disk_delta_seq
                {
                    entry.last_used = now_tick;
                    let engine_arc = Arc::clone(&entry.engine);
                    let eng_freshness = {
                        let eng = engine_arc.lock().unwrap_or_else(|e| e.into_inner());
                        eng.freshness()
                    };
                    let freshness = match sync_freshness {
                        Some(mut sf) => {
                            sf.read_only |= eng_freshness.read_only;
                            sf.legacy_compat |= eng_freshness.legacy_compat;
                            sf.worktree_overlay |= eng_freshness.worktree_overlay;
                            sf
                        }
                        None => eng_freshness,
                    };
                    return Ok((engine_arc, freshness, warnings));
                }
            }
        }

        // Open (or reopen after epoch/delta advance) the QueryEngine.
        let engine = QueryEngine::open(&canonical)?;
        let eng_freshness = engine.freshness();
        let freshness = match sync_freshness {
            Some(mut sf) => {
                sf.read_only |= eng_freshness.read_only;
                sf.legacy_compat |= eng_freshness.legacy_compat;
                sf.worktree_overlay |= eng_freshness.worktree_overlay;
                sf
            }
            None => eng_freshness,
        };
        let engine_arc = Arc::new(Mutex::new(engine));

        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.contains_key(&canonical) && guard.len() >= self.max_repos {
            if let Some(evict_key) = guard
                .iter()
                .min_by_key(|(_, v)| v.last_used)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&evict_key);
            }
        }
        guard.insert(
            canonical,
            CachedRepo {
                engine: Arc::clone(&engine_arc),
                manifest_epoch: disk_epoch,
                manifest_delta_seq: disk_delta_seq,
                last_used: now_tick,
            },
        );
        Ok((engine_arc, freshness, warnings))
    }

    /// Run `f` with the `@seen` table of the conversation that `epoch` names.
    ///
    /// The flag passed to `f` allows `@seen` compression. It is true only when the table already
    /// belongs to that conversation: agents that share one server must never get `@seen` for a
    /// body that another agent received. A missing or unknown `epoch` starts a new conversation.
    fn with_conversation<R>(
        &self,
        base: &str,
        epoch: &EpochArg,
        snapshot_epoch: u64,
        f: impl FnOnce(&mut SeenSession, bool) -> R,
    ) -> ConversationTurn<R> {
        let chain_key = |id: u64| format!("{base}::chain::{id}");
        let mut guard = self.seen_sessions.lock().unwrap_or_else(|e| e.into_inner());

        let mut unknown_epoch = None;
        let (key, token) = match epoch {
            EpochArg::Named(name) => {
                (format!("{base}::named::{name}"), name.escape_debug().to_string())
            }
            EpochArg::Chain(id) if guard.contains_key(&chain_key(*id)) => {
                (chain_key(*id), id.to_string())
            }
            EpochArg::Chain(_) | EpochArg::Fresh => {
                if let EpochArg::Chain(id) = epoch {
                    unknown_epoch = Some(*id);
                }
                let id = self.last_chain_id.fetch_add(1, Ordering::Relaxed) + 1;
                (chain_key(id), id.to_string())
            }
        };

        let known = guard.contains_key(&key);
        if !known && guard.len() >= MAX_SEEN_SESSIONS {
            let oldest = guard
                .iter()
                .min_by_key(|(_, s)| s.last_used)
                .map(|(k, _)| k.clone());
            if let Some(oldest) = oldest {
                guard.remove(&oldest);
            }
        }
        let session = guard.entry(key).or_insert_with(|| TrackedSession {
            seen: SeenSession::new(snapshot_epoch),
            last_used: 0,
        });
        session.last_used = self.tick.fetch_add(1, Ordering::Relaxed);
        session.seen.sync_epoch(snapshot_epoch);
        session.seen.display_epoch = Some(token.clone());
        ConversationTurn {
            result: f(&mut session.seen, known),
            token,
            unknown_epoch,
        }
    }
}

fn read_manifest_marker(manifest_path: &Path, wt_manifest_path: &Path) -> (u64, u32) {
    if manifest_path.is_file() {
        return match CurrentManifest::read_from(manifest_path) {
            Ok(m) => (m.epoch, m.delta_seq),
            Err(_) => (0, 0),
        };
    }
    if wt_manifest_path.is_file() {
        return match WorktreeManifest::read_from(wt_manifest_path) {
            Ok(m) => (m.base_epoch, m.overlay_seq),
            Err(_) => (0, 0),
        };
    }
    (0, 0)
}

/// Shared MCP server state reused across `stdio`, HTTP/SSE, `/v1/query`, and `pano daemon`.
pub struct McpServerState {
    default_repo_root: Option<PathBuf>,
    pool: Arc<RepoPool>,
    effective_config: EffectiveConfig,
    telemetry: Arc<TelemetryBatcher>,
}

impl McpServerState {
    #[must_use]
    pub fn new(opts: McpServerOptions) -> Self {
        let telemetry = Arc::new(TelemetryBatcher::new(opts.effective_config.telemetry.clone()));
        let pool = Arc::new(RepoPool::new(
            opts.max_repos,
            opts.auto_sync,
            opts.effective_config.clone(),
        ));
        Self {
            default_repo_root: opts.default_repo_root,
            pool,
            effective_config: opts.effective_config,
            telemetry,
        }
    }

    #[must_use]
    pub fn telemetry(&self) -> &Arc<TelemetryBatcher> {
        &self.telemetry
    }

    pub fn flush_telemetry(&self) {
        self.telemetry.flush();
    }

    #[must_use]
    pub fn pool(&self) -> &Arc<RepoPool> {
        &self.pool
    }

    #[must_use]
    pub fn default_repo_root(&self) -> Option<&Path> {
        self.default_repo_root.as_deref()
    }

    #[must_use]
    pub fn active_repos(&self) -> Vec<String> {
        self.pool.active_repos()
    }

    pub fn invalidate_repo(&self, repo_root: &Path) {
        self.pool.invalidate(repo_root);
    }

    /// Resolve and security-check a `project_path` parameter (`E302` refusal on traversal,
    /// NUL bytes, `/` root, or `$HOME` directory).
    pub fn resolve_project_root(&self, project_path: Option<&str>) -> McpResult<PathBuf> {
        let raw = match project_path {
            Some(p) => {
                let trimmed = p.trim();
                if trimmed.is_empty() {
                    return Err(McpError::PathRefusal {
                        path: p.to_string(),
                        reason: "project_path cannot be empty".to_string(),
                    });
                }
                validate_project_path_safety(trimmed)?;
                let pb = PathBuf::from(trimmed);
                if pb.is_absolute() {
                    pb
                } else if let Some(base) = &self.default_repo_root {
                    base.join(pb)
                } else {
                    std::env::current_dir()?.join(pb)
                }
            }
            None => match &self.default_repo_root {
                Some(base) => base.clone(),
                None => std::env::current_dir()?,
            },
        };

        // Refuse filesystem root `/` or `$HOME` directly.
        validate_not_system_root(&raw)?;

        // Try discovering enclosing `.panograph`/`.codegraph`/`.git` repo root if path exists.
        if raw.exists() {
            if let Ok(resolved) = resolve_index_root(&raw) {
                let disc_root = resolved.discovery().root().to_path_buf();
                if validate_not_system_root(&disc_root).is_ok() {
                    return Ok(disc_root);
                }
            }
        }
        Ok(raw)
    }

    /// Resolve `(index_root, active_repo_prefix, caller_cwd)` for a tool call so umbrella
    /// children share one pooled `QueryEngine` while keeping per-call caller-location context.
    fn resolve_project_context(
        &self,
        project_path: Option<&str>,
    ) -> McpResult<(PathBuf, Option<String>, PathBuf)> {
        let caller_root = self.resolve_project_root(project_path)?;
        if let Ok(resolved) = resolve_index_root(&caller_root) {
            let idx_root = resolved.index_root().to_path_buf();
            let active_prefix = resolved.active_repo_prefix().map(ToString::to_string);
            if validate_not_system_root(&idx_root).is_ok() {
                return Ok((idx_root, active_prefix, caller_root));
            }
        }
        Ok((caller_root.clone(), None, caller_root))
    }

    /// Handle a single JSON-RPC 2.0 request synchronously (returns `None` for notifications).
    #[must_use]
    pub fn handle_jsonrpc_value(
        &self,
        raw: Value,
        session_id: &str,
    ) -> Option<JsonRpcResponse> {
        let req: JsonRpcRequest = match serde_json::from_value(raw) {
            Ok(r) => r,
            Err(err) => {
                return Some(JsonRpcResponse::err(
                    Value::Null,
                    -32600,
                    format!("Invalid Request: {err}"),
                    None,
                ));
            }
        };

        // JSON-RPC notifications have no `id` and expect no response.
        let is_notification = req.id.is_none() || req.method.starts_with("notifications/");
        let id = req.id.clone().unwrap_or(Value::Null);

        if is_notification {
            return None;
        }

        let resp = match req.method.as_str() {
            "initialize" => self.handle_initialize(id, req.params.as_ref()),
            "ping" => JsonRpcResponse::ok(id, json!({})),
            "tools/list" => JsonRpcResponse::ok(id, tools_list_payload()),
            "tools/call" => self.handle_tools_call(id, req.params.as_ref(), session_id),
            other => JsonRpcResponse::err(
                id,
                -32601,
                format!("Method not found: {other}"),
                None,
            ),
        };
        Some(resp)
    }

    /// Async wrapper that offloads synchronous `QueryEngine` / SQLite / `flock` work
    /// onto `tokio::task::spawn_blocking`.
    pub async fn handle_jsonrpc_async(
        self: &Arc<Self>,
        raw: Value,
        session_id: String,
    ) -> Option<JsonRpcResponse> {
        let state = Arc::clone(self);
        match tokio::task::spawn_blocking(move || state.handle_jsonrpc_value(raw, &session_id))
            .await
        {
            Ok(resp) => resp,
            Err(join_err) => Some(JsonRpcResponse::ok(
                Value::Null,
                serde_json::to_value(ToolCallResult::hard_error(format!(
                    "internal task failure: {join_err}"
                )))
                .unwrap_or_else(|_| json!({ "isError": true })),
            )),
        }
    }

    fn handle_initialize(&self, id: Value, params: Option<&Value>) -> JsonRpcResponse {
        let client_proto = params
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str)
            .unwrap_or(MCP_PROTOCOL_VERSION);
        let negotiated = match client_proto {
            "2024-11-05" | "2025-03-26" | "2025-06-18" => client_proto,
            _ => MCP_PROTOCOL_VERSION,
        };

        JsonRpcResponse::ok(
            id,
            json!({
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {
                        "listChanged": false
                    }
                },
                "serverInfo": {
                    "name": "panograph",
                    "version": env!("CARGO_PKG_VERSION"),
                    "schemaVersion": MCP_SCHEMA_VERSION
                },
                "instructions": SERVER_INSTRUCTIONS
            }),
        )
    }

    fn handle_tools_call(
        &self,
        id: Value,
        params: Option<&Value>,
        session_id: &str,
    ) -> JsonRpcResponse {
        let Some(params_obj) = params.and_then(Value::as_object) else {
            return JsonRpcResponse::ok(
                id,
                serde_json::to_value(ToolCallResult::recoverable(
                    "Invalid tools/call params: expected JSON object with `name` and `arguments`.",
                ))
                .expect("serialize ToolCallResult"),
            );
        };

        let Some(tool_name) = params_obj.get("name").and_then(Value::as_str) else {
            return JsonRpcResponse::ok(
                id,
                serde_json::to_value(ToolCallResult::recoverable(
                    "Missing tool `name`. Available tools: pano_query, pano_impact, pano_audit.",
                ))
                .expect("serialize ToolCallResult"),
            );
        };

        let args = params_obj
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| Value::Object(Map::new()));

        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.dispatch_tool(tool_name, args, session_id)
        }));

        let tool_res = match outcome {
            Ok(res) => res,
            Err(panic_payload) => {
                let msg = panic_payload
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| panic_payload.downcast_ref::<String>().map(String::as_str))
                    .unwrap_or("unexpected internal panic");
                ToolCallResult::hard_error(format!("internal error: {msg}"))
            }
        };

        JsonRpcResponse::ok(
            id,
            serde_json::to_value(tool_res).expect("serialize ToolCallResult"),
        )
    }

    /// Execute one of the 3 orthogonal MCP tools and return a [`ToolCallResult`].
    #[must_use]
    pub fn dispatch_tool(&self, tool_name: &str, args: Value, session_id: &str) -> ToolCallResult {
        let started = std::time::Instant::now();
        // Strip optional OpenCode server prefix (`panograph_pano_query` / `codegraph_pano_query`).
        let normalized = tool_name
            .strip_prefix("panograph_")
            .or_else(|| tool_name.strip_prefix("pano_mcp_"))
            .unwrap_or(tool_name);

        let project_arg = args
            .get("project_path")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let raw_query = args
            .get("query")
            .or_else(|| args.get("target"))
            .or_else(|| args.get("selector"))
            .or_else(|| args.get("action"))
            .or_else(|| args.get("check"))
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let op_name = match normalized {
            "pano_query" => match args.get("mode").and_then(Value::as_str) {
                Some("map") => "map",
                Some("read") => "read",
                Some("flow") => "flow",
                _ => "find",
            },
            "pano_impact" => match args.get("action").and_then(Value::as_str) {
                Some("simulate") => "simulate",
                Some("tests") => "tests",
                Some("contracts") => "contracts",
                _ => "blast",
            },
            "pano_audit" => match args
                .get("action")
                .or_else(|| args.get("check"))
                .and_then(Value::as_str)
            {
                Some("contracts") => "contracts",
                Some("dead_code") => "dead_code",
                Some("cycles") => "cycles",
                Some("health") => "health",
                Some("communities") => "communities",
                Some("chokepoints") => "chokepoints",
                Some("bridges") => "bridges",
                _ => "check",
            },
            _ => normalized,
        };

        let res = match normalized {
            "pano_query" => self.exec_pano_query(args, session_id),
            "pano_impact" => self.exec_pano_impact(args, session_id),
            "pano_audit" => self.exec_pano_audit(args),
            other => ToolCallResult::recoverable(format!(
                "Unknown tool '{other}'. Available Panograph tools: pano_query, pano_impact, pano_audit."
            )),
        };

        let text = res
            .content
            .first()
            .map(|c| c.text.as_str())
            .unwrap_or_default();
        let bytes = res.content.iter().map(|c| c.text.len()).sum::<usize>();
        let seen_saved = text
            .lines()
            .filter(|l| l.contains("@seen") && !l.starts_with("PANO:"))
            .count();
        let hits = parse_mcp_hits(text);
        let fresh = parse_mcp_freshness(text);
        let repo_tag = self
            .resolve_project_root(project_arg.as_deref())
            .ok()
            .map(|p| repo_telemetry_tag(&p));
        let preds = raw_query
            .as_deref()
            .map(extract_query_predicates)
            .unwrap_or_default();
        let scrubbed_q = if self.effective_config.telemetry.record_queries {
            raw_query
                .as_deref()
                .map(scrub_telemetry_query)
                .filter(|s| !s.is_empty())
        } else {
            None
        };
        let ev = TelemetryEvent {
            ts: now_unix_secs(),
            v: TELEMETRY_SCHEMA_VERSION,
            src: "mcp".to_string(),
            op: op_name.to_string(),
            harness: std::env::var("HORDO_HARNESS").ok().filter(|s| !s.is_empty()),
            repo: repo_tag,
            ms: TelemetryEvent::round_ms(started.elapsed().as_secs_f64() * 1000.0),
            fresh,
            hits,
            bytes,
            seen_saved,
            preds,
            q: scrubbed_q,
        };
        self.telemetry.record(&ev);

        res
    }

    /// Execute a `/v1/query` remote call returning either a strict `pano.v1` JSON envelope
    /// or compact tree / raw text.
    pub fn execute_v1_query(
        &self,
        tool: &str,
        format: &str,
        args: Value,
        session_id: &str,
    ) -> McpResult<V1QueryResponse> {
        let normalized = match tool.trim() {
            "query" | "pano_query" | "find" | "flow" | "read" | "map" => "pano_query",
            "impact" | "pano_impact" | "blast" | "simulate" | "tests" => "pano_impact",
            "audit" | "pano_audit" | "check" | "dead_code" | "contracts" | "cycles" | "health"
            | "communities" | "chokepoints" | "bridges" => "pano_audit",
            other => {
                return Err(McpError::Http(format!(
                    "unsupported /v1/query tool '{other}' (expected query|impact|audit)"
                )));
            }
        };

        if format.eq_ignore_ascii_case("tree") || format.eq_ignore_ascii_case("raw") {
            let mut merged = match args {
                Value::Object(m) => m,
                _ => Map::new(),
            };
            merged
                .entry("format".to_string())
                .or_insert_with(|| Value::String(format.to_ascii_lowercase()));
            let res = self.dispatch_tool(normalized, Value::Object(merged), session_id);
            if res.is_error {
                let msg = res
                    .content
                    .first()
                    .map(|c| c.text.clone())
                    .unwrap_or_else(|| "E302 path refusal".to_string());
                return Err(McpError::PathRefusal {
                    path: "<request>".to_string(),
                    reason: msg,
                });
            }
            let text = res
                .content
                .into_iter()
                .map(|c| c.text)
                .collect::<Vec<_>>()
                .join("\n");
            return Ok(V1QueryResponse::Text(text));
        }

        // Strict `pano.v1` JSON envelope mode.
        let envelope = match normalized {
            "pano_query" => self.exec_pano_query_envelope(args, true, session_id)?,
            "pano_impact" => self.exec_pano_impact_envelope(args, true, session_id)?,
            "pano_audit" => self.exec_pano_audit_envelope(args, true)?,
            _ => unreachable!(),
        };
        Ok(V1QueryResponse::Json(envelope))
    }

    // -------------------------------------------------------------------------
    // Tool 1: pano_query
    // -------------------------------------------------------------------------

    fn exec_pano_query(&self, args: Value, session_id: &str) -> ToolCallResult {
        let input: PanoQueryInput = match serde_json::from_value(args) {
            Ok(i) => i,
            Err(err) => {
                return ToolCallResult::recoverable(format!(
                    "Invalid pano_query arguments: {err}. Expected `{{\"query\": \"...\", \"mode\": \"auto|flow|read|map\"}}`."
                ));
            }
        };
        let epoch_arg = match input.epoch_arg() {
            Ok(arg) => arg,
            Err(guidance) => return ToolCallResult::recoverable(guidance),
        };

        let mode = input
            .mode
            .as_deref()
            .unwrap_or("auto")
            .trim()
            .to_ascii_lowercase();
        let format = input
            .format
            .as_deref()
            .unwrap_or("tree")
            .trim()
            .to_ascii_lowercase();

        if let Err(err) = validate_pano_query_bounds(&mode, &input) {
            return if format == "json" {
                map_json_error_to_tool_result("query", err)
            } else {
                map_error_to_tool_result(err)
            };
        }

        if format == "json" {
            let val = serde_json::to_value(&input).unwrap_or(Value::Null);
            return match self.exec_pano_query_envelope(val, false, session_id) {
                Ok(env) => ToolCallResult::success(
                    serde_json::to_string(&env).unwrap_or_else(|_| "{}".to_string()),
                ),
                Err(err) => map_json_error_to_tool_result("query", err),
            };
        }

        let (repo_root, active_repo_prefix, caller_cwd) =
            match self.resolve_project_context(input.project_path.as_deref()) {
                Ok(v) => v,
                Err(err) => return map_error_to_tool_result(err),
            };
        let (repo_filter, remaining_scope) = extract_repo_scope(input.scope.as_deref());

        let (engine_arc, freshness, mut warnings) = match self.pool.acquire(&repo_root) {
            Ok(v) => v,
            Err(err) => return map_error_to_tool_result(err),
        };
        self.pool
            .maybe_push_legacy_turn1_warning(session_id, &repo_root, &freshness, &mut warnings);
        let engine = engine_arc.lock().unwrap_or_else(|e| e.into_inner());
        let current_epoch = engine.snapshot_epoch();
        let max_chars = input
            .max_chars
            .unwrap_or(DEFAULT_MAX_CHARS)
            .clamp(MIN_QUERY_CHARS, MAX_QUERY_CHARS);

        let mut tool_res = match mode.as_str() {
            "auto" => {
                let effective_query =
                    combine_scope_and_query(remaining_scope.as_deref(), &input.query);
                let find_opts = FindOptions {
                    limit: match input.limit {
                        Some(0) => 0,
                        Some(n) => n.clamp(1, 10_000),
                        None => 25,
                    },
                    max_chars,
                    cwd: Some(caller_cwd.clone()),
                    active_repo_prefix: active_repo_prefix.clone(),
                    repo_filter: repo_filter.clone(),
                    ..FindOptions::default()
                };
                let find_res = match engine.find(&effective_query, &find_opts) {
                    Ok(r) => r,
                    Err(err) => return map_error_to_tool_result(McpError::Query(err)),
                };
                if find_res.matches.is_empty()
                    && find_res.literal_hits.is_empty()
                    && find_res.flows.is_empty()
                {
                    let banner = find_res
                        .warnings
                        .iter()
                        .find(|w| w.starts_with(SYNTAX_WARNING_PREFIX));
                    if let Some(banner) = banner {
                        return ToolCallResult::recoverable(format!(
                            "{banner}\nThe plain words matched nothing (snapshot={current_epoch}). Fix the selector and call pano_query again."
                        ));
                    }
                    return ToolCallResult::recoverable(format!(
                        "No symbols matched '{}'. Try a shorter symbol name, `file:<path>`, or `pano_query(mode=\"map\")` to inspect indexed packages and files (snapshot={current_epoch}).",
                        input.query
                    ));
                }

                let wire_format = if format == "raw" {
                    WireFormat::Raw
                } else {
                    WireFormat::Tree
                };
                let warnings_bytes: usize = warnings.iter().map(|w| w.len() + 8).sum();
                let pack_max_chars = if input.max_chars.is_some() {
                    max_chars.saturating_sub(128 + warnings_bytes).max(256)
                } else {
                    max_chars
                };
                let base_opts = KnapsackOptions {
                    max_chars: pack_max_chars,
                    format: wire_format,
                    read_hint: ReadHint::Mcp,
                    ..KnapsackOptions::default()
                };

                // Emitted bodies are recorded on every call, so the first call that passes
                // `epoch` already compresses what this conversation received before.
                let base = format!("{session_id}::{}", repo_root.display());
                let turn = self.pool.with_conversation(
                    &base,
                    &epoch_arg,
                    current_epoch,
                    |seen, compress_seen| {
                        let opts = KnapsackOptions {
                            compress_seen,
                            ..base_opts
                        };
                        pack_find_result(&engine, &find_res, &opts, Some(seen))
                    },
                );
                let packed = turn.result;

                let mut out = format!(
                    "PANO: epoch={} bodies={} deduped={} overflow={}\n",
                    turn.token,
                    packed.bodies_included,
                    packed.bodies_seen_deduped,
                    packed.overflow_count
                );
                if let Some(unknown) = turn.unknown_epoch {
                    out.push_str(&format!(
                        "WARN: unknown epoch {unknown}; returned full bodies under epoch={}\n",
                        turn.token
                    ));
                }
                for w in &warnings {
                    out.push_str(&format!("WARN: {w}\n"));
                }
                out.push_str(&label_snapshot_in_header(&packed.text, current_epoch));
                ToolCallResult::success(out)
            }
            "flow" => {
                // Keep `repo:` / `scope` separate from flow endpoints so `try_split_flow_endpoints`
                // never breaks on `(scope) & (A ~> B)`.
                if let Some((from, to)) = try_split_flow_endpoints(&input.query) {
                    let flow_res = match engine.flow(&from, &to, &FlowOptions::default()) {
                        Ok(r) => r,
                        Err(err) => return map_error_to_tool_result(McpError::Query(err)),
                    };
                    let mut missing = Vec::new();
                    for end in [&from, &to] {
                        if let Ok(expr) = parse_selector(end) {
                            engine.collect_missing_symbols(&expr, &mut missing);
                        }
                    }
                    ToolCallResult::success(format_flow_text(
                        &flow_res,
                        &from,
                        &to,
                        current_epoch,
                        &missing,
                        max_chars,
                    ))
                } else {
                    let effective_query =
                        combine_scope_and_query(remaining_scope.as_deref(), &input.query);
                    let find_opts = FindOptions {
                        limit: match input.limit {
                            Some(0) => 0,
                            Some(n) => n.clamp(1, MAX_QUERY_LIMIT),
                            None => 25,
                        },
                        max_chars,
                        include_flows: true,
                        include_blast: false,
                        cwd: Some(caller_cwd.clone()),
                        active_repo_prefix: active_repo_prefix.clone(),
                        repo_filter: repo_filter.clone(),
                        ..FindOptions::default()
                    };
                    let find_res = match engine.find(&effective_query, &find_opts) {
                        Ok(r) => r,
                        Err(err) => return map_error_to_tool_result(McpError::Query(err)),
                    };
                    if find_res.matches.is_empty()
                        && find_res.literal_hits.is_empty()
                        && find_res.flows.is_empty()
                    {
                        let banner = find_res
                            .warnings
                            .iter()
                            .find(|w| w.starts_with(SYNTAX_WARNING_PREFIX));
                        if let Some(banner) = banner {
                            return ToolCallResult::recoverable(format!(
                                "{banner}\nThe plain words matched nothing (snapshot={current_epoch}). Fix the selector and call pano_query again."
                            ));
                        }
                        return ToolCallResult::recoverable(format!(
                            "No symbols matched '{}'. Try a shorter symbol name, `A ~> B`, or `pano_query(mode=\"map\")` (snapshot={current_epoch}).",
                            input.query
                        ));
                    }
                    let wire_format = if format == "raw" {
                        WireFormat::Raw
                    } else {
                        WireFormat::Tree
                    };
                    let warnings_bytes: usize = warnings.iter().map(|w| w.len() + 8).sum();
                    let pack_max_chars = if input.max_chars.is_some() {
                        max_chars.saturating_sub(128 + warnings_bytes).max(256)
                    } else {
                        max_chars
                    };
                    let base_opts = KnapsackOptions {
                        max_chars: pack_max_chars,
                        format: wire_format,
                        read_hint: ReadHint::Mcp,
                        ..KnapsackOptions::default()
                    };
                    let base = format!("{session_id}::{}", repo_root.display());
                    let turn = self.pool.with_conversation(
                        &base,
                        &epoch_arg,
                        current_epoch,
                        |seen, compress_seen| {
                            let opts = KnapsackOptions {
                                compress_seen,
                                ..base_opts
                            };
                            pack_find_result(&engine, &find_res, &opts, Some(seen))
                        },
                    );
                    let packed = turn.result;
                    let mut out = format!(
                        "PANO: epoch={} bodies={} deduped={} overflow={}\n",
                        turn.token,
                        packed.bodies_included,
                        packed.bodies_seen_deduped,
                        packed.overflow_count
                    );
                    if let Some(unknown) = turn.unknown_epoch {
                        out.push_str(&format!(
                            "WARN: unknown epoch {unknown}; returned full bodies under epoch={}\n",
                            turn.token
                        ));
                    }
                    for w in &warnings {
                        out.push_str(&format!("WARN: {w}\n"));
                    }
                    out.push_str(&label_snapshot_in_header(&packed.text, current_epoch));
                    ToolCallResult::success(out)
                }
            }
            "read" => {
                let rel_or_sym = input.query.trim();
                if rel_or_sym.is_empty() {
                    return ToolCallResult::recoverable(
                        "Empty query for mode=\"read\". Pass a repo-relative file path or symbol name.",
                    );
                }
                // Explicitly check for E302 path traversal / absolute host path.
                if looks_like_unsafe_path(rel_or_sym) {
                    if let Err(err) = validate_repo_rel_path(rel_or_sym) {
                        return ToolCallResult::hard_error(err.to_string());
                    }
                }
                let direct_rel = if engine.file_by_path(rel_or_sym).is_some() {
                    Some(rel_or_sym.to_string())
                } else if let Some(pfx) = active_repo_prefix.as_deref() {
                    let cand = format!("{}/{rel_or_sym}", pfx.trim_matches('/'));
                    engine.file_by_path(&cand).map(|_| cand)
                } else {
                    None
                };
                let (file_path, start_line, end_line) = if let Some(rel) = direct_rel
                {
                    let start = input.offset.unwrap_or(1).max(1) as u32;
                    let count = input.limit.unwrap_or(120).clamp(1, 500) as u32;
                    (rel, start, start.saturating_add(count).saturating_sub(1))
                } else {
                    let nids = engine.lookup_symbol_nodes(rel_or_sym);
                    let Some(detail) = nids.first().and_then(|&n| engine.get_node_detail(n)) else {
                        return ToolCallResult::recoverable(format!(
                            "File or symbol '{rel_or_sym}' not found in index (snapshot={current_epoch}). Try `pano_query(query=\"{rel_or_sym}\", mode=\"auto\")`."
                        ));
                    };
                    let start = input
                        .offset
                        .map(|o| o.max(1) as u32)
                        .unwrap_or(detail.start_line.max(1));
                    let end = input
                        .limit
                        .map(|l| start.saturating_add(l.clamp(1, 500) as u32).saturating_sub(1))
                        .unwrap_or(detail.end_line.max(start));
                    (detail.file_path, start, end)
                };

                // Re-validate path before touching disk.
                if let Err(err) = validate_repo_rel_path(&file_path) {
                    return ToolCallResult::hard_error(err.to_string());
                }

                match engine.read_source_lines_with_prefix(
                    &file_path,
                    start_line,
                    end_line,
                    active_repo_prefix.as_deref(),
                ) {
                    Some((resolved_path, lines)) => {
                        let file_path = resolved_path;
                        if lines.is_empty() && start_line > 1 {
                            return ToolCallResult::recoverable(format!(
                                "Invalid offset={start_line}: exceeds file length of '{file_path}'."
                            ));
                        }
                        let actual_end = lines.last().map_or(start_line, |(ln, _)| *ln);
                        let mut out = format!(
                            "READ: {file_path}:{start_line}-{actual_end} (snapshot={current_epoch})\n"
                        );
                        for (idx, (line_no, line)) in lines.iter().enumerate() {
                            let entry = format!("{line_no}\t{line}\n");
                            let footer = format!(
                                "... [truncated at L{line_no} — pano_query mode=read offset={line_no}]\n"
                            );
                            let needs_footer_room = idx + 1 < lines.len();
                            if out.len() + entry.len() > max_chars
                                || (needs_footer_room
                                    && out.len() + entry.len() + footer.len() > max_chars)
                            {
                                if out.len() + footer.len() <= max_chars {
                                    out.push_str(&footer);
                                } else {
                                    let short_footer = format!("... [truncated at L{line_no}]\n");
                                    if out.len() + short_footer.len() <= max_chars {
                                        out.push_str(&short_footer);
                                    }
                                }
                                break;
                            }
                            out.push_str(&entry);
                        }
                        ToolCallResult::success(out)
                    }
                    None => ToolCallResult::recoverable(format!(
                        "Could not read source lines for '{file_path}:{start_line}-{end_line}' on disk."
                    )),
                }
            }
            "map" => {
                let raw_filter = if input.query.trim().is_empty() || input.query.trim() == "*" {
                    None
                } else {
                    Some(input.query.trim())
                };
                let (eff_filter, empty_repo_match) = combine_repo_filter_expr(
                    &engine,
                    repo_filter.as_deref(),
                    active_repo_prefix.as_deref(),
                    raw_filter,
                );
                let map_res = if empty_repo_match {
                    MapResult::default()
                } else {
                    match engine.map(eff_filter.as_deref()) {
                        Ok(r) => r,
                        Err(err) => return map_error_to_tool_result(McpError::Query(err)),
                    }
                };
                let mut text = format_map_text(&map_res, current_epoch, max_chars);
                if !engine.nested_repos().is_empty() {
                    let cwd_note = active_repo_prefix
                        .as_deref()
                        .map(|p| format!(" · cwd: repo:{p}"))
                        .unwrap_or_default();
                    let header_note = format!(
                        "[umbrella: {} repos{cwd_note}]\n",
                        engine.nested_repos().len()
                    );
                    text = format!("{header_note}{text}");
                }
                ToolCallResult::success(text)
            }
            other => ToolCallResult::recoverable(format!(
                "Unknown pano_query mode '{other}'. Valid modes: auto, flow, read, map."
            )),
        };
        if !warnings.is_empty() {
            let mut prefix = String::new();
            for w in &warnings {
                prefix.push_str(&format!("WARN: {w}\n"));
            }
            if let Some(first) = tool_res.content.first_mut() {
                if !first.text.contains(&prefix) {
                    first.text = format!("{prefix}{}", first.text);
                }
            }
        }
        if let Some(budget) = input.max_chars {
            for c in &mut tool_res.content {
                if c.text.len() > budget {
                    c.text = cap_text_to_max_chars(&c.text, budget);
                }
            }
        }
        tool_res
    }

    fn exec_pano_query_envelope(
        &self,
        args: Value,
        remote: bool,
        session_id: &str,
    ) -> McpResult<PanoEnvelope<Value>> {
        let input: PanoQueryInput = serde_json::from_value(args)?;
        let (repo_root, active_repo_prefix, caller_cwd) =
            self.resolve_project_context(input.project_path.as_deref())?;
        let (repo_filter, remaining_scope) = extract_repo_scope(input.scope.as_deref());
        let (engine_arc, mut freshness, mut warnings) = self.pool.acquire(&repo_root)?;
        self.pool
            .maybe_push_legacy_turn1_warning(session_id, &repo_root, &freshness, &mut warnings);
        if remote {
            freshness.mode = FreshnessMode::Remote;
        }
        let engine = engine_arc.lock().unwrap_or_else(|e| e.into_inner());
        let epoch = engine.snapshot_epoch();
        let mode = input
            .mode
            .as_deref()
            .unwrap_or("auto")
            .trim()
            .to_ascii_lowercase();
        validate_pano_query_bounds(&mode, &input)?;
        let repo_root_str = repo_root.display().to_string();

        let (cmd, data, is_truncated, extra_warnings) = match mode.as_str() {
            "flow" => {
                if let Some((from, to)) = try_split_flow_endpoints(&input.query) {
                    let res: FlowResult = engine.flow(&from, &to, &FlowOptions::default())?;
                    ("flow", serde_json::to_value(res)?, false, Vec::new())
                } else {
                    let effective_query =
                        combine_scope_and_query(remaining_scope.as_deref(), &input.query);
                    let max_chars = input
                        .max_chars
                        .unwrap_or(DEFAULT_MAX_CHARS)
                        .clamp(MIN_QUERY_CHARS, MAX_QUERY_CHARS);
                    let limit = match input.limit {
                        Some(0) => 0,
                        Some(n) => n.clamp(1, MAX_QUERY_LIMIT),
                        None => 25,
                    };
                    let opts = FindOptions {
                        limit,
                        max_chars,
                        include_flows: true,
                        include_blast: false,
                        cwd: Some(caller_cwd.clone()),
                        active_repo_prefix: active_repo_prefix.clone(),
                        repo_filter: repo_filter.clone(),
                        ..FindOptions::default()
                    };
                    let mut res: FindResult = engine.find(&effective_query, &opts)?;
                    let trim_warn = input.max_chars.and_then(|budget| {
                        trim_find_result_to_json_budget(
                            &mut res,
                            budget,
                            &input.query,
                            &repo_root_str,
                            epoch,
                            &freshness,
                            &warnings,
                        )
                    });
                    let is_truncated = res.omitted_matches > 0
                        || res.omitted_neighbors > 0
                        || res.omitted_flows > 0
                        || trim_warn.is_some();
                    let mut extra_warnings = res.warnings.clone();
                    if let Some(w) = trim_warn {
                        extra_warnings.push(w);
                    }
                    ("flow", serde_json::to_value(res)?, is_truncated, extra_warnings)
                }
            }
            "map" => {
                let raw_filter = if input.query.trim().is_empty() || input.query.trim() == "*" {
                    None
                } else {
                    Some(input.query.trim())
                };
                let (eff_filter, empty_repo_match) = combine_repo_filter_expr(
                    &engine,
                    repo_filter.as_deref(),
                    active_repo_prefix.as_deref(),
                    raw_filter,
                );
                let res: MapResult = if empty_repo_match {
                    MapResult::default()
                } else {
                    engine.map(eff_filter.as_deref())?
                };
                ("map", serde_json::to_value(res)?, false, Vec::new())
            }
            "read" => {
                let rel_or_sym = input.query.trim();
                if rel_or_sym.is_empty() {
                    return Err(McpError::InvalidParams(
                        "Empty query for mode=\"read\". Pass a repo-relative file path or symbol name."
                            .to_string(),
                    ));
                }
                if looks_like_unsafe_path(rel_or_sym) {
                    validate_repo_rel_path(rel_or_sym)?;
                }
                let direct_rel = if engine.file_by_path(rel_or_sym).is_some() {
                    Some(rel_or_sym.to_string())
                } else if let Some(pfx) = active_repo_prefix.as_deref() {
                    let cand = format!("{}/{rel_or_sym}", pfx.trim_matches('/'));
                    engine.file_by_path(&cand).map(|_| cand)
                } else {
                    None
                };
                let (file_path, start, end) = if let Some(rel) = direct_rel {
                    let s = input.offset.unwrap_or(1).max(1) as u32;
                    let c = input.limit.unwrap_or(120).clamp(1, 500) as u32;
                    (rel, s, s.saturating_add(c).saturating_sub(1))
                } else {
                    let nids = engine.lookup_symbol_nodes(rel_or_sym);
                    let Some(detail) = nids.first().and_then(|&n| engine.get_node_detail(n)) else {
                        return Err(McpError::InvalidParams(format!(
                            "File or symbol '{rel_or_sym}' not found in index (snapshot={epoch})."
                        )));
                    };
                    let s = input
                        .offset
                        .map(|o| o.max(1) as u32)
                        .unwrap_or(detail.start_line.max(1));
                    let e = input
                        .limit
                        .map(|l| s.saturating_add(l.clamp(1, 500) as u32).saturating_sub(1))
                        .unwrap_or(detail.end_line.max(s));
                    (detail.file_path, s, e)
                };
                validate_repo_rel_path(&file_path)?;
                let Some((resolved_path, lines)) = engine.read_source_lines_with_prefix(
                    &file_path,
                    start,
                    end,
                    active_repo_prefix.as_deref(),
                ) else {
                    return Err(McpError::InvalidParams(format!(
                        "Could not read source lines for '{file_path}:{start}-{end}' on disk."
                    )));
                };
                let file_path = resolved_path;
                if lines.is_empty() && start > 1 {
                    return Err(McpError::InvalidParams(format!(
                        "Invalid offset={start}: exceeds file length of '{file_path}'."
                    )));
                }
                let actual_end = lines.last().map_or(start, |(ln, _)| *ln);
                (
                    "read",
                    json!({ "file_path": file_path, "start_line": start, "end_line": actual_end, "lines": lines }),
                    false,
                    Vec::new(),
                )
            }
            _ => {
                let effective_query =
                    combine_scope_and_query(remaining_scope.as_deref(), &input.query);
                let max_chars = input
                    .max_chars
                    .unwrap_or(DEFAULT_MAX_CHARS)
                    .clamp(MIN_QUERY_CHARS, MAX_QUERY_CHARS);
                let limit = match input.limit {
                    Some(0) => 0,
                    Some(n) => n.clamp(1, MAX_QUERY_LIMIT),
                    None => 25,
                };
                let opts = FindOptions {
                    limit,
                    max_chars,
                    cwd: Some(caller_cwd.clone()),
                    active_repo_prefix: active_repo_prefix.clone(),
                    repo_filter: repo_filter.clone(),
                    ..FindOptions::default()
                };
                let mut res: FindResult = engine.find(&effective_query, &opts)?;
                let trim_warn = input.max_chars.and_then(|budget| {
                    trim_find_result_to_json_budget(
                        &mut res,
                        budget,
                        &input.query,
                        &repo_root_str,
                        epoch,
                        &freshness,
                        &warnings,
                    )
                });
                let is_truncated = res.omitted_matches > 0
                    || res.omitted_neighbors > 0
                    || res.omitted_flows > 0
                    || trim_warn.is_some();
                let mut extra_warnings = res.warnings.clone();
                if let Some(w) = trim_warn {
                    extra_warnings.push(w);
                }
                (
                    "query",
                    serde_json::to_value(res)?,
                    is_truncated,
                    extra_warnings,
                )
            }
        };

        let mut env = PanoEnvelope::new(
            cmd,
            Some(input.query),
            repo_root_str,
            epoch,
            freshness,
            data,
        )
        .with_truncated(is_truncated);
        for w in warnings.into_iter().chain(extra_warnings) {
            env = env.with_warning(w);
        }
        if let Some(budget) = input.max_chars {
            enforce_envelope_json_budget(&mut env, budget);
        }
        Ok(env)
    }

    // -------------------------------------------------------------------------
    // Tool 2: pano_impact
    // -------------------------------------------------------------------------

    fn exec_pano_impact(&self, args: Value, session_id: &str) -> ToolCallResult {
        let input: PanoImpactInput = match serde_json::from_value(args.clone()) {
            Ok(i) => i,
            Err(err) => {
                return ToolCallResult::recoverable(format!(
                    "Invalid pano_impact arguments: {err}. Expected `{{\"action\": \"blast|simulate|tests\", \"target\": \"...\"}}`."
                ));
            }
        };

        if let Err(err) = validate_pano_impact_bounds(&input) {
            return map_error_to_tool_result(err);
        }

        let format = input
            .format
            .as_deref()
            .unwrap_or("tree")
            .trim()
            .to_ascii_lowercase();
        if format == "json" {
            return match self.exec_pano_impact_envelope(args, false, session_id) {
                Ok(env) => ToolCallResult::success(
                    serde_json::to_string(&env).unwrap_or_else(|_| "{}".to_string()),
                ),
                Err(err) => map_json_error_to_tool_result("impact", err),
            };
        }

        let (repo_root, active_repo_prefix, _caller_cwd) =
            match self.resolve_project_context(input.project_path.as_deref()) {
                Ok(r) => r,
                Err(err) => return map_error_to_tool_result(err),
            };
        let (repo_filter, _remaining_scope) = extract_repo_scope(input.scope.as_deref());

        let (engine_arc, freshness, mut warnings) = match self.pool.acquire(&repo_root) {
            Ok(v) => v,
            Err(err) => return map_error_to_tool_result(err),
        };
        self.pool
            .maybe_push_legacy_turn1_warning(session_id, &repo_root, &freshness, &mut warnings);
        let engine = engine_arc.lock().unwrap_or_else(|e| e.into_inner());
        let epoch = engine.snapshot_epoch();
        let depth = input.depth.unwrap_or(DEFAULT_IMPACT_DEPTH).clamp(1, 10);
        let row_limit = input.limit.unwrap_or(0).min(MAX_QUERY_LIMIT);
        let action = input.action.trim().to_ascii_lowercase();
        let with_warnings = |mut text: String| -> String {
            if !warnings.is_empty() {
                let mut prefix = String::new();
                for w in &warnings {
                    prefix.push_str(&format!("WARN: {w}\n"));
                }
                text = format!("{prefix}{text}");
            }
            text
        };

        match action.as_str() {
            "blast" => match engine
                .blast_scoped(
                    &input.target,
                    depth,
                    0,
                    repo_filter.as_deref(),
                    active_repo_prefix.as_deref(),
                )
                .map_err(McpError::Query)
            {
                Ok(res) => {
                    let mut text = format_blast_text(&res, epoch, row_limit);
                    if engine.is_blast_target_missing(&input.target, &res) {
                        text.push_str(&engine.missing_report(&[input.target.trim().to_string()]));
                    }
                    ToolCallResult::success(with_warnings(text))
                }
                Err(err) => map_error_to_tool_result(err),
            },
            "simulate" => {
                let vedit = match input.into_virtual_edit() {
                    Ok(v) => v,
                    Err(msg) => return ToolCallResult::recoverable(msg),
                };
                match simulate_edit(&engine, vedit) {
                    Ok(report) => ToolCallResult::success(with_warnings(format_simulation_text(
                        &report, epoch, row_limit,
                    ))),
                    Err(err) => map_error_to_tool_result(McpError::Query(err)),
                }
            }
            "tests" => {
                // Optional passive coverage import before computing TIA.
                if let Some(ref cov_path_raw) = input.coverage_path {
                    if let Err(err) = validate_optional_coverage_path(&repo_root, cov_path_raw) {
                        return map_error_to_tool_result(err);
                    }
                    let resolved_cov = resolve_coverage_path(&repo_root, cov_path_raw);
                    match std::fs::read_to_string(&resolved_cov) {
                        Ok(raw_cov) => match detect_coverage_format(&raw_cov) {
                            Ok(fmt) => {
                                if !engine.is_read_only() && !engine.is_legacy_v18() {
                                    if let Ok(rw_db) = open_db_rw(engine.db_path()) {
                                        let _ = import_coverage_into_db(
                                            &rw_db,
                                            &engine,
                                            &raw_cov,
                                            fmt,
                                            None,
                                        );
                                    }
                                }
                            }
                            Err(err) => {
                                return ToolCallResult::recoverable(format!(
                                    "Could not parse coverage file '{}': {err}",
                                    resolved_cov.display()
                                ));
                            }
                        },
                        Err(err) => {
                            return ToolCallResult::recoverable(format!(
                                "Coverage file '{}' could not be read: {err}",
                                resolved_cov.display()
                            ));
                        }
                    }
                }

                // If coverage was just imported into SQLite, reopen engine briefly for fresh observed edges.
                let report = if input.coverage_path.is_some() {
                    drop(engine);
                    self.pool.invalidate(&repo_root);
                    let (reloaded_arc, _, _) = match self.pool.acquire(&repo_root) {
                        Ok(v) => v,
                        Err(err) => return map_error_to_tool_result(err),
                    };
                    let reloaded = reloaded_arc.lock().unwrap_or_else(|e| e.into_inner());
                    compute_tia_scoped(
                        &reloaded,
                        &input.target,
                        depth,
                        repo_filter.as_deref(),
                        active_repo_prefix.as_deref(),
                    )
                } else {
                    compute_tia_scoped(
                        &engine,
                        &input.target,
                        depth,
                        repo_filter.as_deref(),
                        active_repo_prefix.as_deref(),
                    )
                };

                match report {
                    Ok((tia, missing)) => ToolCallResult::success(with_warnings(format_tia_text(
                        &tia,
                        &input.target,
                        epoch,
                        depth,
                        missing,
                    ))),
                    Err(err) => map_error_to_tool_result(err),
                }
            }
            other => ToolCallResult::recoverable(format!(
                "Unknown pano_impact action '{other}'. Valid actions: blast, simulate, tests."
            )),
        }
    }

    fn exec_pano_impact_envelope(
        &self,
        args: Value,
        remote: bool,
        session_id: &str,
    ) -> McpResult<PanoEnvelope<Value>> {
        let input: PanoImpactInput = serde_json::from_value(args)?;
        validate_pano_impact_bounds(&input)?;
        let (repo_root, active_repo_prefix, _caller_cwd) =
            self.resolve_project_context(input.project_path.as_deref())?;
        let (repo_filter, _remaining_scope) = extract_repo_scope(input.scope.as_deref());
        let (engine_arc, mut freshness, mut warnings) = self.pool.acquire(&repo_root)?;
        self.pool
            .maybe_push_legacy_turn1_warning(session_id, &repo_root, &freshness, &mut warnings);
        if remote {
            freshness.mode = FreshnessMode::Remote;
        }
        let engine = engine_arc.lock().unwrap_or_else(|e| e.into_inner());
        let epoch = engine.snapshot_epoch();
        let depth = input.depth.unwrap_or(DEFAULT_IMPACT_DEPTH).clamp(1, 10);
        let row_limit = input.limit.unwrap_or(0).min(MAX_QUERY_LIMIT);
        let action = input.action.trim().to_ascii_lowercase();
        let target = input.target.clone();
        let mut is_truncated = false;

        let (cmd, data) = match action.as_str() {
            "blast" => {
                let res: BlastResult = engine.blast_scoped(
                    &target,
                    depth,
                    row_limit,
                    repo_filter.as_deref(),
                    active_repo_prefix.as_deref(),
                )?;
                if res.truncated {
                    is_truncated = true;
                    warnings.extend(res.warnings.iter().cloned());
                }
                if engine.is_blast_target_missing(&target, &res) {
                    let report = engine.missing_report(&[target.trim().to_string()]);
                    warnings.push(report.trim_end().to_string());
                }
                ("blast", serde_json::to_value(res)?)
            }
            "simulate" => {
                let edit = input.into_virtual_edit().map_err(McpError::InvalidParams)?;
                let res: SimulationReport = simulate_edit(&engine, edit)?;
                warnings.extend(res.warnings.iter().cloned());
                ("simulate", serde_json::to_value(res)?)
            }
            "tests" => {
                let (res, missing) = compute_tia_scoped(
                    &engine,
                    &target,
                    depth,
                    repo_filter.as_deref(),
                    active_repo_prefix.as_deref(),
                )?;
                if missing {
                    let report = engine.missing_report(&[target.trim().to_string()]);
                    warnings.push(report.trim_end().to_string());
                }
                ("tests", serde_json::to_value(res)?)
            }
            other => {
                return Err(McpError::Http(format!(
                    "unknown pano_impact action '{other}' (expected blast|simulate|tests)"
                )));
            }
        };

        let mut env = PanoEnvelope::new(
            cmd,
            Some(target),
            repo_root.display().to_string(),
            epoch,
            freshness,
            data,
        )
        .with_truncated(is_truncated);
        for w in warnings {
            env = env.with_warning(w);
        }
        Ok(env)
    }

    // -------------------------------------------------------------------------
    // Tool 3: pano_audit
    // -------------------------------------------------------------------------

    fn exec_pano_audit(&self, args: Value) -> ToolCallResult {
        let input: PanoAuditInput = match serde_json::from_value(args.clone()) {
            Ok(i) => i,
            Err(err) => {
                return ToolCallResult::recoverable(format!(
                    "Invalid pano_audit arguments: {err}. Expected `{{\"action\": \"dead_code|unreachable_files|contracts|cycles|health|communities|chokepoints|bridges\"}}`."
                ));
            }
        };

        if let Err(err) = validate_pano_audit_bounds(&input) {
            return map_error_to_tool_result(err);
        }

        let format = input
            .format
            .as_deref()
            .unwrap_or("tree")
            .trim()
            .to_ascii_lowercase();
        if format == "json" {
            return match self.exec_pano_audit_envelope(args, false) {
                Ok(env) => ToolCallResult::success(
                    serde_json::to_string(&env).unwrap_or_else(|_| "{}".to_string()),
                ),
                Err(err) => map_json_error_to_tool_result("audit", err),
            };
        }

        let (repo_root, active_repo_prefix, caller_cwd) =
            match self.resolve_project_context(input.project_path.as_deref()) {
                Ok(r) => r,
                Err(err) => return map_error_to_tool_result(err),
            };
        let (repo_filter, _remaining_scope) = extract_repo_scope(input.scope.as_deref());

        let action = input.action.trim().to_ascii_lowercase();
        let limit = input.limit.unwrap_or(50).clamp(1, 500);

        // `health` works even on unindexed repos (returns structured IndexState::NotIndexed),
        // while indexed repos run the same non-blocking auto-sync check so stale/locked/broken
        // states surface explicit `WARN:` banners.
        if action == "health" {
            let eff = load_effective_config(
                Some(&repo_root),
                &EnvOverrides::default(),
                &CliOverrides::default(),
            )
            .map(|l| l.effective)
            .unwrap_or_else(|_| self.effective_config.clone());
            let mut warnings = Vec::new();
            let has_index = repo_root
                .join(".panograph")
                .join(CURRENT_MANIFEST_FILE)
                .is_file()
                || pano_workspace::discover_repo(&repo_root).ok().is_some_and(|d| {
                    matches!(
                        d.checkout,
                        pano_workspace::GitCheckout::LinkedWorktree { ref main_root, .. }
                            if main_root.join(".panograph").join(CURRENT_MANIFEST_FILE).is_file()
                    )
                });
            if has_index
                && let Ok((_, _, acq_warnings)) = self.pool.acquire(&repo_root)
            {
                warnings = acq_warnings;
            }
            return match status_report(&caller_cwd, &eff) {
                Ok(report) => {
                    if let IndexState::LegacyCodegraph(ref legacy) = report.index {
                        warnings.push(legacy.hint.clone());
                    }
                    let mut text = format_health_text(&report);
                    if !warnings.is_empty() {
                        let mut prefix = String::new();
                        for w in &warnings {
                            prefix.push_str(&format!("WARN: {w}\n"));
                        }
                        text = format!("{prefix}{text}");
                    }
                    ToolCallResult::success(text)
                }
                Err(err) => map_error_to_tool_result(McpError::Query(err)),
            };
        }

        // Multi-repo contract join when `repos` is provided on `contracts`.
        if action == "contracts" {
            if let Some(ref extra_repos) = input.repos {
                if !extra_repos.is_empty() {
                    return match self.audit_multi_repo_contracts(
                        &repo_root,
                        extra_repos,
                        input.filter.as_deref(),
                        input.orphans_only.unwrap_or(false),
                        limit,
                    ) {
                        Ok(text) => ToolCallResult::success(text),
                        Err(err) => map_error_to_tool_result(err),
                    };
                }
            }
        }

        let (engine_arc, _freshness, warnings) = match self.pool.acquire(&repo_root) {
            Ok(v) => v,
            Err(err) => return map_error_to_tool_result(err),
        };
        let engine = engine_arc.lock().unwrap_or_else(|e| e.into_inner());
        let epoch = engine.snapshot_epoch();
        let with_warnings = |mut text: String| -> String {
            if !warnings.is_empty() {
                let mut prefix = String::new();
                for w in &warnings {
                    prefix.push_str(&format!("WARN: {w}\n"));
                }
                text = format!("{prefix}{text}");
            }
            text
        };
        let scoped_prefixes = repo_filter
            .as_deref()
            .map(|pat| engine.match_repo_prefixes(Some(pat), active_repo_prefix.as_deref()));

        match action.as_str() {
            "dead_code" => {
                let mode = if input.include_exported.unwrap_or(false)
                    || input
                        .filter
                        .as_deref()
                        .is_some_and(|f| f.eq_ignore_ascii_case("all"))
                {
                    DeadMode::All
                } else {
                    DeadMode::Private
                };
                let mut report = analyze_dead_code(&engine, mode);
                if let Some(ref prefixes) = scoped_prefixes {
                    filter_dead_code_report(&mut report, prefixes);
                }
                ToolCallResult::success(with_warnings(format_dead_code_text(&report, epoch, limit)))
            }
            "unreachable_files" => {
                let mode = if input.include_tests.unwrap_or(false)
                    || input.include_generated.unwrap_or(false)
                    || input
                        .filter
                        .as_deref()
                        .is_some_and(|f| f.eq_ignore_ascii_case("all"))
                {
                    OrphanMode::All
                } else {
                    OrphanMode::Src
                };
                let mut report = find_unreachable_files(&engine, mode);
                if let Some(ref prefixes) = scoped_prefixes {
                    filter_unreachable_report(&mut report, prefixes);
                }
                ToolCallResult::success(with_warnings(format_unreachable_text(
                    &report, epoch, limit,
                )))
            }
            "contracts" => {
                let mut query = build_contract_query(
                    input.filter.as_deref(),
                    input.orphans_only.unwrap_or(false),
                );
                if let Some(ref pat) = repo_filter {
                    let pkg_ids: HashSet<_> = engine
                        .package_ids_for_repo_pattern(Some(pat), active_repo_prefix.as_deref())
                        .into_iter()
                        .collect();
                    query.pkg_ids = Some(pkg_ids);
                }
                match engine.contracts(&query) {
                    Ok(report) => ToolCallResult::success(with_warnings(format_contracts_text(
                        &report, epoch, limit,
                    ))),
                    Err(err) => map_error_to_tool_result(McpError::Query(err)),
                }
            }
            "cycles" => {
                let (eff_filter, empty_repo_match) = combine_repo_filter_expr(
                    &engine,
                    repo_filter.as_deref(),
                    active_repo_prefix.as_deref(),
                    input.filter.as_deref(),
                );
                if empty_repo_match {
                    ToolCallResult::success(with_warnings(format_cycles_text(
                        &MapResult::default(),
                        epoch,
                        limit,
                    )))
                } else {
                    match engine.map(eff_filter.as_deref()) {
                        Ok(map_res) => ToolCallResult::success(with_warnings(format_cycles_text(
                            &map_res, epoch, limit,
                        ))),
                        Err(err) => map_error_to_tool_result(McpError::Query(err)),
                    }
                }
            }
            "communities" => {
                let gamma = input.gamma.unwrap_or(DEFAULT_LEIDEN_GAMMA);
                let mut report = detect_communities(&engine, gamma);
                if let Some(ref prefixes) = scoped_prefixes {
                    filter_communities_report(&mut report, prefixes);
                }
                ToolCallResult::success(with_warnings(format_communities_text(
                    &report, epoch, limit,
                )))
            }
            "chokepoints" => {
                let mut report = detect_chokepoints(&engine);
                if let Some(ref prefixes) = scoped_prefixes {
                    filter_chokepoints_report(&mut report, prefixes);
                }
                ToolCallResult::success(with_warnings(format_chokepoints_text(
                    &report, epoch, limit,
                )))
            }
            "bridges" => {
                let mut report = detect_bridges(&engine);
                if let Some(ref prefixes) = scoped_prefixes {
                    filter_bridges_report(&mut report, prefixes);
                }
                ToolCallResult::success(with_warnings(format_bridges_text(&report, epoch, limit)))
            }
            other => ToolCallResult::recoverable(format!(
                "Unknown pano_audit action '{other}'. Valid actions: dead_code, unreachable_files, contracts, cycles, health, communities, chokepoints, bridges."
            )),
        }
    }

    fn exec_pano_audit_envelope(
        &self,
        args: Value,
        remote: bool,
    ) -> McpResult<PanoEnvelope<Value>> {
        let input: PanoAuditInput = serde_json::from_value(args)?;
        validate_pano_audit_bounds(&input)?;
        let (repo_root, active_repo_prefix, caller_cwd) =
            self.resolve_project_context(input.project_path.as_deref())?;
        let (repo_filter, _remaining_scope) = extract_repo_scope(input.scope.as_deref());
        let action = input.action.trim().to_ascii_lowercase();

        if action == "health" {
            let eff = load_effective_config(
                Some(&repo_root),
                &EnvOverrides::default(),
                &CliOverrides::default(),
            )
            .map(|l| l.effective)
            .unwrap_or_else(|_| self.effective_config.clone());
            let mut freshness = Freshness::default();
            let mut warnings = Vec::new();
            let has_index = repo_root
                .join(".panograph")
                .join(CURRENT_MANIFEST_FILE)
                .is_file()
                || pano_workspace::discover_repo(&repo_root).ok().is_some_and(|d| {
                    matches!(
                        d.checkout,
                        pano_workspace::GitCheckout::LinkedWorktree { ref main_root, .. }
                            if main_root.join(".panograph").join(CURRENT_MANIFEST_FILE).is_file()
                    )
                });
            if has_index
                && let Ok((_, acq_freshness, acq_warnings)) = self.pool.acquire(&repo_root)
            {
                freshness = acq_freshness;
                warnings = acq_warnings;
            }
            let report: StatusReport = status_report(&caller_cwd, &eff)?;
            if report.read_only {
                freshness.read_only = true;
            }
            if report.legacy_compat {
                freshness.legacy_compat = true;
            }
            if let IndexState::LegacyCodegraph(ref legacy) = report.index {
                warnings.push(legacy.hint.clone());
            }
            if freshness.mode == FreshnessMode::Fresh
                && has_unsynced_changes(&caller_cwd, &eff).unwrap_or(false)
            {
                freshness.mode = if report.read_only {
                    FreshnessMode::ReadOnly
                } else {
                    FreshnessMode::NotSynced
                };
            }
            if remote {
                freshness.mode = FreshnessMode::Remote;
            }
            let epoch = report.snapshot_epoch;
            let mut env = PanoEnvelope::new(
                "health",
                input.filter,
                repo_root.display().to_string(),
                epoch,
                freshness,
                serde_json::to_value(report)?,
            );
            for w in warnings {
                env = env.with_warning(w);
            }
            return Ok(env);
        }

        let (engine_arc, mut freshness, warnings) = self.pool.acquire(&repo_root)?;
        if remote {
            freshness.mode = FreshnessMode::Remote;
        }
        let engine = engine_arc.lock().unwrap_or_else(|e| e.into_inner());
        let epoch = engine.snapshot_epoch();
        let scoped_prefixes = repo_filter
            .as_deref()
            .map(|pat| engine.match_repo_prefixes(Some(pat), active_repo_prefix.as_deref()));

        let (cmd, data) = match action.as_str() {
            "dead_code" => {
                let mode = if input.include_exported.unwrap_or(false) {
                    DeadMode::All
                } else {
                    DeadMode::Private
                };
                let mut report: DeadCodeReport = analyze_dead_code(&engine, mode);
                if let Some(ref prefixes) = scoped_prefixes {
                    filter_dead_code_report(&mut report, prefixes);
                }
                ("dead_code", serde_json::to_value(report)?)
            }
            "unreachable_files" => {
                let mode = if input.include_tests.unwrap_or(false) {
                    OrphanMode::All
                } else {
                    OrphanMode::Src
                };
                let mut report: UnreachableFilesReport = find_unreachable_files(&engine, mode);
                if let Some(ref prefixes) = scoped_prefixes {
                    filter_unreachable_report(&mut report, prefixes);
                }
                ("unreachable_files", serde_json::to_value(report)?)
            }
            "contracts" => {
                let mut query = build_contract_query(
                    input.filter.as_deref(),
                    input.orphans_only.unwrap_or(false),
                );
                if let Some(ref pat) = repo_filter {
                    let pkg_ids: HashSet<_> = engine
                        .package_ids_for_repo_pattern(Some(pat), active_repo_prefix.as_deref())
                        .into_iter()
                        .collect();
                    query.pkg_ids = Some(pkg_ids);
                }
                let report: ContractsReport = engine.contracts(&query)?;
                ("contracts", serde_json::to_value(report)?)
            }
            "cycles" => {
                let (eff_filter, empty_repo_match) = combine_repo_filter_expr(
                    &engine,
                    repo_filter.as_deref(),
                    active_repo_prefix.as_deref(),
                    input.filter.as_deref(),
                );
                let map_res: MapResult = if empty_repo_match {
                    MapResult::default()
                } else {
                    engine.map(eff_filter.as_deref())?
                };
                ("cycles", serde_json::to_value(map_res.cycles)?)
            }
            "communities" => {
                let gamma = input.gamma.unwrap_or(DEFAULT_LEIDEN_GAMMA);
                let mut report: CommunityReport = detect_communities(&engine, gamma);
                if let Some(ref prefixes) = scoped_prefixes {
                    filter_communities_report(&mut report, prefixes);
                }
                ("communities", serde_json::to_value(report)?)
            }
            "chokepoints" => {
                let mut report: ChokepointReport = detect_chokepoints(&engine);
                if let Some(ref prefixes) = scoped_prefixes {
                    filter_chokepoints_report(&mut report, prefixes);
                }
                ("chokepoints", serde_json::to_value(report)?)
            }
            "bridges" => {
                let mut report: BridgeReport = detect_bridges(&engine);
                if let Some(ref prefixes) = scoped_prefixes {
                    filter_bridges_report(&mut report, prefixes);
                }
                ("bridges", serde_json::to_value(report)?)
            }
            other => {
                return Err(McpError::Http(format!(
                    "unknown pano_audit action '{other}'"
                )));
            }
        };

        let mut env = PanoEnvelope::new(
            cmd,
            input.filter,
            repo_root.display().to_string(),
            epoch,
            freshness,
            data,
        );
        for w in warnings {
            env = env.with_warning(w);
        }
        Ok(env)
    }

    fn audit_multi_repo_contracts(
        &self,
        primary_root: &Path,
        repos: &[String],
        filter: Option<&str>,
        orphans_only: bool,
        limit: usize,
    ) -> McpResult<String> {
        let mut all_roots = vec![primary_root.to_path_buf()];
        for r in repos {
            let resolved = self.resolve_project_root(Some(r))?;
            if !all_roots.contains(&resolved) {
                all_roots.push(resolved);
            }
        }

        // Join persisted contracts across repositories by `(contract_type, normalized_key)`.
        let mut grouped: BTreeMap<(String, String), (Vec<String>, Vec<String>)> = BTreeMap::new();
        for root in &all_roots {
            let (engine_arc, _, _) = self.pool.acquire(root)?;
            let engine = engine_arc.lock().unwrap_or_else(|e| e.into_inner());
            let repo_label = root
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("repo")
                .to_string();
            let report = engine.contracts(&ContractQuery::default())?;
            for g in report.groups {
                let norm = normalize_contract_key(g.contract_type, &g.key);
                if let Some(f) = filter {
                    if !f.is_empty()
                        && !norm.contains(f)
                        && !g.contract_type.as_str().eq_ignore_ascii_case(f)
                    {
                        continue;
                    }
                }
                let entry = grouped
                    .entry((g.contract_type.as_str().to_string(), norm))
                    .or_default();
                for p in &g.producers {
                    entry.0.push(format!("{repo_label}:{}:{}", p.file_path, p.line));
                }
                for c in &g.consumers {
                    entry.1.push(format!("{repo_label}:{}:{}", c.file_path, c.line));
                }
            }
        }

        let mut out = format!(
            "CONTRACTS (multi-repo join across {} repos): {} groups\n",
            all_roots.len(),
            grouped.len()
        );
        let mut emitted = 0usize;
        for ((ctype, key), (producers, consumers)) in grouped {
            let is_orphan = producers.is_empty() || consumers.is_empty();
            if orphans_only && !is_orphan {
                continue;
            }
            if emitted >= limit {
                break;
            }
            let status = if !producers.is_empty() && !consumers.is_empty() {
                "matched"
            } else {
                "orphan"
            };
            out.push_str(&format!(
                "- [{status}] {ctype} {key} (producers={}, consumers={})\n",
                producers.len(),
                consumers.len()
            ));
            emitted += 1;
        }
        Ok(out)
    }
}

/// Output returned by [`McpServerState::execute_v1_query`].
#[derive(Debug, Clone)]
pub enum V1QueryResponse {
    Json(PanoEnvelope<Value>),
    Text(String),
}

// =============================================================================
// Tool Inputs & JSON Schemas
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PanoQueryInput {
    query: String,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default, alias = "projectPath")]
    project_path: Option<String>,
    #[serde(default, alias = "maxChars")]
    max_chars: Option<usize>,
    #[serde(default)]
    epoch: Option<Value>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    limit: Option<usize>,
}

impl PanoQueryInput {
    /// Read `epoch`, or return guidance when its value cannot be a token.
    fn epoch_arg(&self) -> std::result::Result<EpochArg, String> {
        let arg = match &self.epoch {
            None | Some(Value::Null) => Some(EpochArg::Fresh),
            Some(Value::Number(n)) => n.as_u64().map(EpochArg::Chain),
            Some(Value::String(s)) => match s.trim() {
                "" => None,
                tok => Some(match tok.parse::<u64>() {
                    Ok(id) => EpochArg::Chain(id),
                    Err(_) => EpochArg::Named(tok.to_string()),
                }),
            },
            Some(Value::Bool(_) | Value::Array(_) | Value::Object(_)) => None,
        };
        arg.ok_or_else(|| {
            "Invalid 'epoch': pass the integer epoch token from a prior pano_query output, a \
             non-empty session name, or omit 'epoch' for full bodies."
                .to_string()
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PanoImpactInput {
    action: String,
    target: String,
    #[serde(default)]
    depth: Option<u8>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    edit: Option<Value>,
    #[serde(default, alias = "projectPath")]
    project_path: Option<String>,
    #[serde(default, alias = "coveragePath")]
    coverage_path: Option<String>,
    #[serde(default, alias = "includeObserved")]
    #[allow(dead_code)]
    include_observed: Option<bool>,
    #[serde(default, alias = "crossTier")]
    #[allow(dead_code)]
    cross_tier: Option<bool>,
    #[serde(default)]
    scope: Option<String>,
}

impl PanoImpactInput {
    fn into_virtual_edit(self) -> std::result::Result<VirtualEdit, String> {
        let Some(edit_val) = self.edit else {
            return Err(
                "Missing `edit` object for action=\"simulate\". Example: `{\"kind\": \"remove\"}` or `{\"kind\": \"rename\", \"new_name\": \"foo\"}`."
                    .to_string(),
            );
        };
        let obj = edit_val
            .as_object()
            .ok_or_else(|| "Expected `edit` to be a JSON object.".to_string())?;
        const ALLOWED_EDIT_KEYS: &[&str] = &[
            "kind",
            "symbol",
            "name",
            "old_name",
            "target",
            "new_name",
            "newName",
            "new_sig",
            "newSig",
            "newSignature",
            "new_signature",
            "signature",
            "table",
            "column",
            "col",
            "old_route",
            "oldRoute",
            "new_route",
            "newRoute",
            "to",
            "value",
        ];
        for (k, v) in obj {
            if !ALLOWED_EDIT_KEYS.contains(&k.as_str()) {
                return Err(format!(
                    "Unknown field `{k}` in `edit` object. Allowed fields: kind, new_name, new_sig, new_route, column, to."
                ));
            }
            if !v.is_string() {
                return Err(format!("Field `edit.{k}` must be a non-empty string."));
            }
        }
        // Validate `edit.kind` and enforce per-kind allowed fields + non-empty values.
        let kind = obj
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                "Missing `edit.kind` (expected rename|remove|change_sig|drop_column|change_route)."
                    .to_string()
            })?
            .trim()
            .to_ascii_lowercase();

        let allowed_for_kind: &[&str] = match kind.as_str() {
            "remove" => &["kind", "symbol", "name", "target"],
            "rename" => &[
                "kind", "symbol", "name", "old_name", "target", "new_name", "newName", "to",
                "value",
            ],
            "change_sig" => &[
                "kind",
                "symbol",
                "name",
                "target",
                "new_sig",
                "newSig",
                "newSignature",
                "new_signature",
                "signature",
                "to",
                "value",
            ],
            "drop_column" => &["kind", "table", "target", "column", "col", "to", "value"],
            "change_route" => &[
                "kind",
                "old_route",
                "oldRoute",
                "target",
                "new_route",
                "newRoute",
                "to",
                "value",
            ],
            other => {
                return Err(format!(
                    "Unknown `edit.kind` '{other}'. Valid kinds: rename, remove, change_sig, drop_column, change_route."
                ));
            }
        };
        for k in obj.keys() {
            if !allowed_for_kind.contains(&k.as_str()) {
                return Err(format!(
                    "Field `edit.{k}` is not valid for edit kind `{kind}`."
                ));
            }
        }

        let str_field = |names: &[&str]| -> std::result::Result<Option<String>, String> {
            for &name in names {
                if let Some(val) = obj.get(name) {
                    let s = val
                        .as_str()
                        .ok_or_else(|| format!("Field `edit.{name}` must be a string."))?;
                    if s.trim().is_empty() {
                        return Err(format!("Field `edit.{name}` must be non-empty."));
                    }
                    return Ok(Some(s.to_string()));
                }
            }
            Ok(None)
        };

        match kind.as_str() {
            "rename" => {
                let symbol = str_field(&["symbol", "old_name", "name", "target"])?
                    .unwrap_or(self.target);
                let new_name = str_field(&["new_name", "newName", "to", "value"])?
                    .ok_or_else(|| "Missing `edit.new_name` for rename simulation.".to_string())?;
                Ok(VirtualEdit::Rename { symbol, new_name })
            }
            "remove" => {
                let symbol = str_field(&["symbol", "name", "target"])?.unwrap_or(self.target);
                Ok(VirtualEdit::Remove { symbol })
            }
            "change_sig" => {
                let symbol = str_field(&["symbol", "name", "target"])?.unwrap_or(self.target);
                let new_sig = str_field(&[
                    "new_sig",
                    "newSig",
                    "newSignature",
                    "new_signature",
                    "signature",
                    "to",
                    "value",
                ])?
                .ok_or_else(|| "Missing `edit.new_sig` for change_sig simulation.".to_string())?;
                Ok(VirtualEdit::ChangeSig { symbol, new_sig })
            }
            "drop_column" => {
                let table = str_field(&["table", "target"])?.unwrap_or(self.target);
                let column = str_field(&["column", "col", "to", "value"])?
                    .ok_or_else(|| "Missing `edit.column` for drop_column simulation.".to_string())?;
                Ok(VirtualEdit::DropColumn { table, column })
            }
            "change_route" => {
                let old_route = str_field(&["old_route", "oldRoute", "target"])?
                    .unwrap_or(self.target);
                let new_route = str_field(&["new_route", "newRoute", "to", "value"])?.ok_or_else(
                    || "Missing `edit.new_route` for change_route simulation.".to_string(),
                )?;
                Ok(VirtualEdit::ChangeRoute {
                    old_route,
                    new_route,
                })
            }
            _ => unreachable!(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PanoAuditInput {
    action: String,
    #[serde(default)]
    filter: Option<String>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default, alias = "projectPath")]
    project_path: Option<String>,
    #[serde(default)]
    repos: Option<Vec<String>>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default, alias = "includeExported")]
    include_exported: Option<bool>,
    #[serde(default, alias = "includeTests")]
    include_tests: Option<bool>,
    #[serde(default, alias = "includeGenerated")]
    include_generated: Option<bool>,
    #[serde(default, alias = "orphansOnly")]
    orphans_only: Option<bool>,
    #[serde(default)]
    gamma: Option<f64>,
    #[serde(default)]
    scope: Option<String>,
}

/// Canonical `tools/list` response exposing the exact 3 orthogonal Panograph tools.
#[must_use]
pub fn tools_list_payload() -> Value {
    json!({
        "tools": [
            {
                "name": "pano_query",
                "description": "Primary code-graph retrieval: symbols, call flows (A ~> B), edit-safe line-numbered source bodies with 4-tier Body-First knapsack & @seen session dedup, and repo topology maps.",
                "annotations": {
                    "readOnlyHint": true
                },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "Symbol bag, Selector Algebra expression, flow (`A ~> B`), or repo-relative path (in mode=\"read\")."
                        },
                        "mode": {
                            "type": "string",
                            "enum": ["auto", "flow", "read", "map"],
                            "default": "auto"
                        },
                        "project_path": {
                            "type": "string",
                            "description": "Optional repository path (defaults to active workspace)."
                        },
                        "max_chars": {
                            "type": "integer",
                            "minimum": 512,
                            "maximum": 200000,
                            "default": 22000
                        },
                        "epoch": {
                            "description": "Optional. Omit it on your first call. Then pass the `epoch=N` token of your own last `PANO:` line, and bodies you already received come back as 1-line @seen refs. A session name of your choice also works. An unknown token returns full bodies."
                        },
                        "format": {
                            "type": "string",
                            "enum": ["tree", "raw", "json"],
                            "default": "tree"
                        },
                        "scope": {
                            "type": "string",
                            "description": "Optional package/path scope filter (e.g. `pkg:auth`)."
                        },
                        "offset": {
                            "type": "integer",
                            "minimum": 1,
                            "description": "1-based start line for mode=\"read\"."
                        },
                        "limit": {
                            "type": "integer",
                            "minimum": 0,
                            "maximum": 10000,
                            "description": "Maximum ranked matches in mode=\"auto\" (default 25; 0 = all matches), or line count in mode=\"read\" (default 120, max 500)."
                        }
                    },
                    "required": ["query"]
                }
            },
            {
                "name": "pano_impact",
                "description": "Pre-edit safety analysis: transitive blast radius (`blast`), <10ms virtual refactor simulation (`simulate`), and minimal affected tests with passive runtime coverage (`tests`).",
                "annotations": {
                    "readOnlyHint": true
                },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["blast", "simulate", "tests"]
                        },
                        "target": {
                            "type": "string",
                            "description": "Symbol, file, route, table, or selector (e.g. `diff:main..HEAD`)."
                        },
                        "depth": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 10,
                            "default": DEFAULT_IMPACT_DEPTH
                        },
                        "limit": {
                            "type": "integer",
                            "minimum": 0,
                            "maximum": 10000,
                            "default": 0,
                            "description": "Maximum rows per section in text output (default 0 = all rows, zero truncation)."
                        },
                        "edit": {
                            "type": "object",
                            "description": "Virtual edit of `target`, required for action=\"simulate\". Example: {\"kind\": \"rename\", \"new_name\": \"foo_v2\"}.",
                            "properties": {
                                "kind": {
                                    "type": "string",
                                    "enum": ["rename", "remove", "change_sig", "drop_column", "change_route"],
                                    "description": "`remove` needs no other field."
                                },
                                "new_name": {
                                    "type": "string",
                                    "description": "For rename, e.g. \"foo_v2\"."
                                },
                                "new_sig": {
                                    "type": "string",
                                    "description": "For change_sig, the full new signature, e.g. \"(id: string, force: boolean)\"."
                                },
                                "new_route": {
                                    "type": "string",
                                    "description": "For change_route, e.g. \"POST /v2/orders\"; `target` is the old route."
                                },
                                "column": {
                                    "type": "string",
                                    "description": "For drop_column, e.g. \"status\"; `target` is the table."
                                },
                                "to": {
                                    "type": "string",
                                    "description": "Short form of new_name, new_sig, new_route or column, e.g. {\"kind\": \"drop_column\", \"to\": \"status\"}."
                                }
                            },
                            "required": ["kind"]
                        },
                        "project_path": {
                            "type": "string"
                        },
                        "scope": {
                            "type": "string",
                            "description": "Optional repository filter (`repo:<name|glob|.>`) or `repo:*`/`all`."
                        },
                        "format": {
                            "type": "string",
                            "enum": ["tree", "raw", "json"],
                            "default": "tree"
                        },
                        "coverage_path": {
                            "type": "string",
                            "description": "Optional coverage artifact (V8, coverage.py, Go coverprofile, LCOV) for passive [observed] TIA."
                        }
                    },
                    "required": ["action", "target"]
                }
            },
            {
                "name": "pano_audit",
                "description": "Repository hygiene, persisted cross-tier contracts, circular import detection, lazy topology audits (Leiden communities, Lengauer-Tarjan chokepoints, Tarjan bridges), and index health diagnostics.",
                "annotations": {
                    "readOnlyHint": true
                },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["dead_code", "unreachable_files", "contracts", "cycles", "health", "communities", "chokepoints", "bridges"]
                        },
                        "gamma": {
                            "type": "number",
                            "minimum": 0.05,
                            "maximum": 2.0,
                            "default": 0.5,
                            "description": "Optional Leiden resolution parameter (`0.05..=2.0`, default `0.25`); applies only to `communities`."
                        },
                        "filter": {
                            "type": "string",
                            "description": "Optional scope, contract type/key filter, or `all`."
                        },
                        "format": {
                            "type": "string",
                            "enum": ["tree", "raw", "json"],
                            "default": "tree"
                        },
                        "project_path": {
                            "type": "string"
                        },
                        "scope": {
                            "type": "string",
                            "description": "Optional repository filter (`repo:<name|glob|.>`) or `repo:*`/`all`."
                        },
                        "repos": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional additional repo paths for multi-repo persisted contract join."
                        },
                        "limit": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 500,
                            "default": 50
                        },
                        "include_exported": {
                            "type": "boolean"
                        },
                        "include_tests": {
                            "type": "boolean"
                        },
                        "include_generated": {
                            "type": "boolean"
                        },
                        "orphans_only": {
                            "type": "boolean"
                        }
                    },
                    "required": ["action"]
                }
            }
        ]
    })
}

// =============================================================================
// Security & Error Mapping Helpers
// =============================================================================

/// Validate a user-supplied `project_path` for `E302` traversal or NUL byte injection.
pub fn validate_project_path_safety(raw: &str) -> McpResult<()> {
    if raw.contains('\0') {
        return Err(McpError::PathRefusal {
            path: raw.to_string(),
            reason: "path contains NUL byte".to_string(),
        });
    }
    let p = Path::new(raw);
    for comp in p.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(McpError::PathRefusal {
                path: raw.to_string(),
                reason: "parent directory traversal ('..') is forbidden".to_string(),
            });
        }
    }
    Ok(())
}

fn validate_not_system_root(path: &Path) -> McpResult<()> {
    let normalized = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if normalized.parent().is_none() {
        return Err(McpError::PathRefusal {
            path: normalized.display().to_string(),
            reason: "refusing filesystem root directory".to_string(),
        });
    }
    if let Ok(home) = std::env::var("HOME") {
        let home_path =
            std::fs::canonicalize(&home).unwrap_or_else(|_| PathBuf::from(home.as_str()));
        if normalized == home_path {
            return Err(McpError::PathRefusal {
                path: normalized.display().to_string(),
                reason: "refusing $HOME root directory".to_string(),
            });
        }
    }
    Ok(())
}

fn looks_like_unsafe_path(s: &str) -> bool {
    s.starts_with('/')
        || s.contains("..")
        || s.contains('\\')
        || s.contains('\0')
        || (s.len() >= 2 && s.as_bytes()[1] == b':')
}

fn validate_optional_coverage_path(repo_root: &Path, raw: &str) -> McpResult<()> {
    if raw.contains('\0') {
        return Err(McpError::PathRefusal {
            path: raw.to_string(),
            reason: "coverage_path contains NUL byte".to_string(),
        });
    }
    let p = Path::new(raw);
    for comp in p.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(McpError::PathRefusal {
                path: raw.to_string(),
                reason: "parent directory traversal ('..') in coverage_path is forbidden"
                    .to_string(),
            });
        }
    }
    if p.is_absolute() {
        let canon_root = std::fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
        let canon_cov = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        if !canon_cov.starts_with(&canon_root) {
            return Err(McpError::PathRefusal {
                path: raw.to_string(),
                reason: "absolute coverage_path escapes repository root".to_string(),
            });
        }
    }
    Ok(())
}

fn resolve_coverage_path(repo_root: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        repo_root.join(p)
    }
}

/// Anti-abandonment error mapping:
/// - `E302` path/security refusals -> `isError: true`.
/// - Every recoverable condition (not indexed, selector syntax, missing symbol, read-only dir)
///   -> `isError: false` with actionable guidance text.
fn map_json_error_to_tool_result(cmd: &str, err: McpError) -> ToolCallResult {
    let base = map_error_to_tool_result(err);
    let msg = base
        .content
        .first()
        .map(|c| c.text.clone())
        .unwrap_or_else(|| "request failed".to_string());
    let env = PanoEnvelope::new(
        cmd,
        None,
        String::new(),
        0,
        Freshness {
            mode: FreshnessMode::NotSynced,
            ..Freshness::default()
        },
        json!({ "error": msg }),
    )
    .with_warning(msg);
    let text = serde_json::to_string(&env).unwrap_or_else(|_| "{}".to_string());
    if base.is_error {
        ToolCallResult::hard_error(text)
    } else {
        ToolCallResult::recoverable(text)
    }
}

fn map_error_to_tool_result(err: McpError) -> ToolCallResult {
    match err {
        McpError::PathRefusal { .. } | McpError::PathValidation(_) => {
            ToolCallResult::hard_error(err.to_string())
        }
        McpError::Query(QueryError::PathOutsideRepo { path, repo_root }) => {
            ToolCallResult::hard_error(format!(
                "E302: path '{path}' escapes repository root '{repo_root}'"
            ))
        }
        McpError::Query(QueryError::NotIndexed { repo_root }) => ToolCallResult::recoverable(
            format!(
                "Repository '{repo_root}' is not initialized for Panograph yet (no .panograph/ or .codegraph/ found). Ask the user to run 'pano init' ('pano index') in that directory, or pass `project_path` pointing to an indexed repository."
            ),
        ),
        McpError::Query(QueryError::Selector(sel_err)) => ToolCallResult::recoverable(format!(
            "Selector syntax issue: {sel_err}. Try a plain symbol name, `A ~> B` flow, or valid predicate (`pkg:`, `file:`, `kind:`, `diff:`)."
        )),
        McpError::Storage(StorageError::UnsupportedNewerIndex {
            required_min_ver,
            current_ver,
            upgrade_cmd,
        }) => ToolCallResult::recoverable(format!(
            "Index requires pano >= {required_min_ver} (current {current_ver}). Ask the user to run `{upgrade_cmd}`."
        )),
        McpError::InvalidParams(msg) => ToolCallResult::recoverable(msg),
        other => ToolCallResult::recoverable(format!(
            "Could not complete Panograph request: {other}"
        )),
    }
}

const MIN_QUERY_CHARS: usize = 512;
const MAX_QUERY_CHARS: usize = 200_000;
const MAX_QUERY_LIMIT: usize = 10_000;
const MAX_READ_LIMIT: usize = 500;

fn validate_format_arg(format: Option<&str>) -> McpResult<()> {
    if let Some(raw) = format {
        let f = raw.trim().to_ascii_lowercase();
        if !matches!(f.as_str(), "tree" | "raw" | "json") {
            return Err(McpError::InvalidParams(format!(
                "Invalid format='{raw}': expected one of tree, raw, json."
            )));
        }
    }
    Ok(())
}

fn validate_pano_query_bounds(mode: &str, input: &PanoQueryInput) -> McpResult<()> {
    if !matches!(mode, "auto" | "flow" | "read" | "map") {
        return Err(McpError::InvalidParams(format!(
            "Invalid mode='{mode}': expected one of auto, flow, read, map."
        )));
    }
    validate_format_arg(input.format.as_deref())?;
    if let Some(off) = input.offset
        && off < 1
    {
        return Err(McpError::InvalidParams(format!(
            "Invalid offset={off}: must be >= 1."
        )));
    }
    if let Some(mc) = input.max_chars
        && !(MIN_QUERY_CHARS..=MAX_QUERY_CHARS).contains(&mc)
    {
        return Err(McpError::InvalidParams(format!(
            "Invalid max_chars={mc}: must be between {MIN_QUERY_CHARS} and {MAX_QUERY_CHARS}."
        )));
    }
    if let Some(lim) = input.limit {
        if mode == "read" {
            if lim == 0 || lim > MAX_READ_LIMIT {
                return Err(McpError::InvalidParams(format!(
                    "Invalid limit={lim} for mode=\"read\": must be between 1 and {MAX_READ_LIMIT}."
                )));
            }
        } else if lim > MAX_QUERY_LIMIT {
            return Err(McpError::InvalidParams(format!(
                "Invalid limit={lim}: exceeds maximum {MAX_QUERY_LIMIT} (pass limit: 0 for all matches)."
            )));
        }
    }
    Ok(())
}

fn is_read_only_resolve_err(err: &pano_resolve::ResolveError) -> bool {
    match err {
        pano_resolve::ResolveError::Storage(StorageError::ReadOnly(_)) => true,
        pano_resolve::ResolveError::Io(io_err)
        | pano_resolve::ResolveError::Storage(StorageError::Io(io_err)) => matches!(
            io_err.kind(),
            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
        ),
        _ => {
            let msg = err.to_string().to_ascii_lowercase();
            msg.contains("readonly database")
                || msg.contains("read-only file system")
                || msg.contains("permission denied")
        }
    }
}

fn validate_pano_impact_bounds(input: &PanoImpactInput) -> McpResult<()> {
    validate_format_arg(input.format.as_deref())?;
    if let Some(lim) = input.limit
        && lim > MAX_QUERY_LIMIT
    {
        return Err(McpError::InvalidParams(format!(
            "Invalid limit={lim}: exceeds maximum {MAX_QUERY_LIMIT} (pass limit: 0 for all rows)."
        )));
    }
    if let Some(d) = input.depth
        && !(1..=10).contains(&d)
    {
        return Err(McpError::InvalidParams(format!(
            "Invalid depth={d}: must be between 1 and 10."
        )));
    }
    Ok(())
}

fn validate_pano_audit_bounds(input: &PanoAuditInput) -> McpResult<()> {
    validate_format_arg(input.format.as_deref())?;
    if let Some(lim) = input.limit
        && !(1..=500).contains(&lim)
    {
        return Err(McpError::InvalidParams(format!(
            "Invalid limit={lim} for pano_audit: must be between 1 and 500."
        )));
    }
    if let Some(gamma) = input.gamma {
        validate_leiden_gamma(gamma).map_err(McpError::InvalidParams)?;
    }
    Ok(())
}

fn measure_find_envelope_len(
    res: &FindResult,
    query: &str,
    repo_root: &str,
    epoch: u64,
    freshness: &Freshness,
    base_warnings: &[String],
    extra_warning: Option<&str>,
) -> usize {
    match serde_json::to_value(res) {
        Ok(data) => {
            let is_truncated = res.omitted_matches > 0
                || res.omitted_neighbors > 0
                || res.omitted_flows > 0
                || extra_warning.is_some();
            let mut env = PanoEnvelope::new(
                "query",
                Some(query.to_owned()),
                repo_root.to_owned(),
                epoch,
                freshness.clone(),
                data,
            )
            .with_truncated(is_truncated);
            for w in base_warnings.iter().chain(res.warnings.iter()) {
                env = env.with_warning(w.clone());
            }
            if let Some(w) = extra_warning {
                env = env.with_warning(w.to_owned());
            }
            serde_json::to_string(&env)
                .map(|s| s.len())
                .unwrap_or(usize::MAX)
        }
        Err(_) => usize::MAX,
    }
}

fn trim_find_result_to_json_budget(
    res: &mut FindResult,
    budget: usize,
    query: &str,
    repo_root: &str,
    epoch: u64,
    freshness: &Freshness,
    base_warnings: &[String],
) -> Option<String> {
    if measure_find_envelope_len(res, query, repo_root, epoch, freshness, base_warnings, None)
        <= budget
    {
        return None;
    }

    let orig_neighbors = res.neighbors.clone();
    let orig_matches = res.matches.clone();
    let base_omitted_neighbors = res.omitted_neighbors;
    let base_omitted_matches = res.omitted_matches;
    let mut trimmed_any = false;

    let trim_warning = |om_m: usize, om_n: usize| -> String {
        format!(
            "JSON trimmed to max_chars={budget} (omitted {om_m} match(es), {om_n} neighbor(s))."
        )
    };

    // 1. Trim neighbors first while preserving all matches.
    if !orig_neighbors.is_empty() {
        let mut lo = 0usize;
        let mut hi = orig_neighbors.len();
        let mut best = 0usize;
        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            res.neighbors.clear();
            res.neighbors.extend_from_slice(&orig_neighbors[..mid]);
            res.omitted_neighbors = base_omitted_neighbors + (orig_neighbors.len() - mid);
            let w = trim_warning(res.omitted_matches, res.omitted_neighbors);
            if measure_find_envelope_len(
                res,
                query,
                repo_root,
                epoch,
                freshness,
                base_warnings,
                Some(&w),
            ) <= budget
            {
                best = mid;
                lo = mid + 1;
            } else if mid == 0 {
                break;
            } else {
                hi = mid - 1;
            }
        }
        res.neighbors.clear();
        res.neighbors.extend_from_slice(&orig_neighbors[..best]);
        res.omitted_neighbors = base_omitted_neighbors + (orig_neighbors.len() - best);
        if best < orig_neighbors.len() {
            trimmed_any = true;
        }
    }

    // 2. If still over budget, trim auxiliary sections before dropping matches.
    let w_aux = trim_warning(res.omitted_matches, res.omitted_neighbors);
    if measure_find_envelope_len(
        res,
        query,
        repo_root,
        epoch,
        freshness,
        base_warnings,
        Some(&w_aux),
    ) > budget
    {
        if !res.flows.is_empty() {
            res.omitted_flows = res.omitted_flows.saturating_add(res.flows.len());
            res.flows.clear();
            trimmed_any = true;
        }
        if !res.contracts.is_empty() {
            res.contracts.clear();
            trimmed_any = true;
        }
        if !res.affected_tests.is_empty() {
            res.affected_tests.clear();
            trimmed_any = true;
        }
        if !res.literal_hits.is_empty() {
            res.literal_hits.clear();
            trimmed_any = true;
        }
        if !res.dynamic_boundaries.is_empty() {
            res.dynamic_boundaries.clear();
            trimmed_any = true;
        }
    }

    // 3. If still over budget with 0 neighbors, trim matches (down to 1, then compact fields,
    //    then 0 if the budget is too small to hold even a single match + envelope).
    let w_after_n = trim_warning(res.omitted_matches, res.omitted_neighbors);
    if !orig_matches.is_empty()
        && measure_find_envelope_len(
            res,
            query,
            repo_root,
            epoch,
            freshness,
            base_warnings,
            Some(&w_after_n),
        ) > budget
    {
        let mut lo = 1usize;
        let mut hi = orig_matches.len();
        let mut best = 1usize;
        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            res.matches.clear();
            res.matches.extend_from_slice(&orig_matches[..mid]);
            res.omitted_matches = base_omitted_matches + (orig_matches.len() - mid);
            let w = trim_warning(res.omitted_matches, res.omitted_neighbors);
            if measure_find_envelope_len(
                res,
                query,
                repo_root,
                epoch,
                freshness,
                base_warnings,
                Some(&w),
            ) <= budget
            {
                best = mid;
                lo = mid + 1;
            } else if mid <= 1 {
                break;
            } else {
                hi = mid - 1;
            }
        }
        res.matches.clear();
        res.matches.extend_from_slice(&orig_matches[..best]);
        res.omitted_matches = base_omitted_matches + (orig_matches.len() - best);
        if best < orig_matches.len() {
            trimmed_any = true;
        }

        // If 1 match still exceeds a tight budget (e.g. max_chars=512), strip verbose
        // optional metadata on that match first, and drop it if even that exceeds budget.
        let w_one = trim_warning(res.omitted_matches, res.omitted_neighbors);
        if measure_find_envelope_len(
            res,
            query,
            repo_root,
            epoch,
            freshness,
            base_warnings,
            Some(&w_one),
        ) > budget
        {
            for m in &mut res.matches {
                m.detail.docstring = None;
                m.detail.decorators = None;
                m.detail.signature = None;
                m.match_reasons.clear();
            }
            trimmed_any = true;
            if measure_find_envelope_len(
                res,
                query,
                repo_root,
                epoch,
                freshness,
                base_warnings,
                Some(&w_one),
            ) > budget
            {
                res.matches.clear();
                res.omitted_matches = base_omitted_matches + orig_matches.len();
            }
        }
    }

    if trimmed_any {
        Some(trim_warning(res.omitted_matches, res.omitted_neighbors))
    } else {
        None
    }
}

fn cap_text_to_max_chars(text: &str, budget: usize) -> String {
    if text.len() <= budget {
        return text.to_owned();
    }
    let mut cut = budget.min(text.len());
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    if let Some(nl) = text[..cut].rfind('\n')
        && nl > 0
    {
        return text[..=nl].to_owned();
    }
    text[..cut].to_owned()
}

fn trim_json_array_key(env: &mut PanoEnvelope<Value>, key: &str, budget: usize) -> bool {
    let Some(orig) = env
        .data
        .as_object()
        .and_then(|o| o.get(key))
        .and_then(Value::as_array)
        .cloned()
    else {
        return false;
    };
    if orig.is_empty() {
        return false;
    }
    let mut lo = 0usize;
    let mut hi = orig.len();
    let mut best = 0usize;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        if let Some(obj) = env.data.as_object_mut() {
            obj.insert(key.to_owned(), Value::Array(orig[..mid].to_vec()));
        }
        let len = serde_json::to_string(env).map(|s| s.len()).unwrap_or(usize::MAX);
        if len <= budget {
            best = mid;
            lo = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            hi = mid - 1;
        }
    }
    if let Some(obj) = env.data.as_object_mut() {
        obj.insert(key.to_owned(), Value::Array(orig[..best].to_vec()));
    }
    best < orig.len()
}

fn enforce_envelope_json_budget(env: &mut PanoEnvelope<Value>, budget: usize) {
    let cur_len = |e: &PanoEnvelope<Value>| {
        serde_json::to_string(e)
            .map(|s| s.len())
            .unwrap_or(usize::MAX)
    };
    if cur_len(env) <= budget {
        return;
    }

    env.truncated = true;
    if env.warnings.is_empty() {
        env.warnings
            .push(format!("JSON trimmed to max_chars={budget}."));
    }

    // 1. Trim mode-specific arrays inside `data` (flow / map / read).
    for key in ["dynamic_boundaries", "paths", "cycles", "files", "packages", "lines"] {
        if cur_len(env) <= budget {
            return;
        }
        let _ = trim_json_array_key(env, key, budget);
    }
    if cur_len(env) <= budget {
        return;
    }

    // 2. Micro-budget fallback (e.g. max_chars=512 where full empty arrays + long repo_root
    //    exceed budget): compact empty/secondary fields in `data` and shorten the trim warning.
    env.warnings = vec![format!("Trimmed to max_chars={budget}.")];
    if let Some(obj) = env.data.as_object_mut() {
        obj.retain(|k, v| {
            matches!(
                k.as_str(),
                "matches"
                    | "omitted_matches"
                    | "omitted_neighbors"
                    | "paths"
                    | "packages"
                    | "files"
                    | "lines"
            ) && !(v.as_array().is_some_and(Vec::is_empty)
                && !matches!(k.as_str(), "matches" | "paths" | "lines"))
        });
    }
    if cur_len(env) <= budget {
        return;
    }

    // 3. Final safety net for pathologically long `selector` or `repo_root` under tiny budgets.
    env.data = json!({});
    if cur_len(env) <= budget {
        return;
    }
    if let Some(sel) = env.selector.as_mut()
        && sel.len() > 24
    {
        let mut cut = 21.min(sel.len());
        while cut > 0 && !sel.is_char_boundary(cut) {
            cut -= 1;
        }
        sel.truncate(cut);
        sel.push_str("...");
    }
    if cur_len(env) <= budget {
        return;
    }
    if env.repo_root.len() > 40 {
        let tail_start = env.repo_root.len().saturating_sub(36);
        let mut start = tail_start;
        while start < env.repo_root.len() && !env.repo_root.is_char_boundary(start) {
            start += 1;
        }
        env.repo_root = format!("...{}", &env.repo_root[start..]);
    }
}

// =============================================================================
// Query & Formatting Helpers
// =============================================================================

fn extract_repo_scope(scope: Option<&str>) -> (Option<String>, Option<String>) {
    let Some(raw) = scope.map(str::trim).filter(|s| !s.is_empty()) else {
        return (None, None);
    };
    if raw == "*" || raw.eq_ignore_ascii_case("all") {
        return (None, None);
    }
    let mut repo_parts = Vec::new();
    let mut rest_parts = Vec::new();
    for tok in raw.split_whitespace() {
        if let Some(val) = tok
            .strip_prefix("repo:")
            .or_else(|| tok.strip_prefix("REPO:"))
        {
            if val != "*" && !val.eq_ignore_ascii_case("all") {
                repo_parts.push(if val.is_empty() { "." } else { val }.to_string());
            }
        } else {
            rest_parts.push(tok);
        }
    }
    let repo_filter = if repo_parts.is_empty() {
        None
    } else {
        Some(repo_parts.join(","))
    };
    let rest = if rest_parts.is_empty() {
        None
    } else {
        Some(rest_parts.join(" "))
    };
    (repo_filter, rest)
}

fn combine_scope_and_query(scope: Option<&str>, query: &str) -> String {
    match scope.map(str::trim) {
        Some(sc) if !sc.is_empty() && !query.contains(sc) => {
            if query.contains("~>") {
                query.to_string()
            } else if query.contains('|') {
                format!("({sc}) & ({query})")
            } else {
                format!("{sc} {query}")
            }
        }
        _ => query.to_string(),
    }
}

fn combine_repo_filter_expr(
    engine: &QueryEngine,
    repo_filter: Option<&str>,
    active_prefix: Option<&str>,
    inner_filter: Option<&str>,
) -> (Option<String>, bool) {
    let Some(pat) = repo_filter.map(str::trim).filter(|s| !s.is_empty()) else {
        return (inner_filter.map(str::to_string), false);
    };
    let prefixes = engine.match_repo_prefixes(Some(pat), active_prefix);
    if prefixes.is_empty() {
        return (None, true);
    }
    let repo_expr = format!("repo:{}", prefixes.join(","));
    match inner_filter.map(str::trim).filter(|s| !s.is_empty()) {
        Some(inner) if inner.contains('|') => (Some(format!("({repo_expr}) & ({inner})")), false),
        Some(inner) => (Some(format!("{repo_expr} {inner}")), false),
        None => (Some(repo_expr), false),
    }
}

fn path_in_prefixes(path: &str, prefixes: &[String]) -> bool {
    prefixes.iter().any(|pfx| {
        let p = pfx.trim_matches('/');
        !p.is_empty()
            && path
                .strip_prefix(p)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn filter_dead_code_report(report: &mut DeadCodeReport, prefixes: &[String]) {
    report
        .dead_symbols
        .retain(|s| path_in_prefixes(&s.file_path, prefixes));
}

fn filter_unreachable_report(report: &mut UnreachableFilesReport, prefixes: &[String]) {
    report
        .orphans
        .retain(|f| path_in_prefixes(&f.path, prefixes));
}

fn filter_communities_report(report: &mut CommunityReport, prefixes: &[String]) {
    for c in &mut report.communities {
        c.files.retain(|f| path_in_prefixes(f, prefixes));
        c.size = c.files.len();
    }
    report.communities.retain(|c| !c.files.is_empty());
}

fn filter_chokepoints_report(report: &mut ChokepointReport, prefixes: &[String]) {
    report
        .chokepoints
        .retain(|n| path_in_prefixes(&n.file, prefixes));
}

fn filter_bridges_report(report: &mut BridgeReport, prefixes: &[String]) {
    report
        .articulation_points
        .retain(|n| path_in_prefixes(&n.file, prefixes));
    report
        .bridges
        .retain(|(a, b)| path_in_prefixes(a, prefixes) || path_in_prefixes(b, prefixes));
}

fn compute_tia_scoped(
    engine: &QueryEngine,
    target: &str,
    depth: u8,
    repo_filter: Option<&str>,
    active_prefix: Option<&str>,
) -> McpResult<(TiaReport, bool)> {
    let trimmed = target.trim();
    if let Some(range) = trimmed.strip_prefix("diff:") {
        let opt_range = if range.trim().is_empty() {
            None
        } else {
            Some(range.trim())
        };
        return Ok((tia_for_diff(engine, opt_range, depth)?, false));
    }
    let blast = engine.blast_scoped(trimmed, depth, 0, repo_filter, active_prefix)?;
    let missing = engine.is_blast_target_missing(trimmed, &blast);
    let nids = if missing {
        Vec::new()
    } else {
        engine.blast_test_seeds(trimmed, &blast)
    };
    Ok((tia_for_symbols(engine, &nids, depth), missing))
}

fn try_split_flow_endpoints(query: &str) -> Option<(String, String)> {
    for sep in ["~>", "->", "=>"] {
        if let Some((a, b)) = query.split_once(sep) {
            let lhs = a.trim();
            let rhs = b.trim();
            if !lhs.is_empty() && !rhs.is_empty() {
                return Some((lhs.to_string(), rhs.to_string()));
            }
            return None;
        }
    }
    let parts: Vec<&str> = query.split_whitespace().collect();
    if parts.len() == 2 {
        let is_op = |tok: &str| {
            tok.starts_with("<-")
                || tok.starts_with("->")
                || tok.starts_with("~>")
                || tok.starts_with('~')
                || tok.starts_with('&')
                || tok.starts_with('|')
                || tok.starts_with('(')
                || tok.ends_with(')')
        };
        if !is_op(parts[0])
            && !is_op(parts[1])
            && parse_selector(parts[0]).is_ok()
            && parse_selector(parts[1]).is_ok()
        {
            return Some((parts[0].to_string(), parts[1].to_string()));
        }
    }
    None
}

fn build_contract_query(filter: Option<&str>, orphans_only: bool) -> ContractQuery {
    let mut q = ContractQuery::default();
    if orphans_only {
        q.statuses.push(ContractStatus::Orphan);
    }
    if let Some(raw) = filter.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(ck) = raw.parse::<ContractKind>() {
            q.types.push(ck);
        } else {
            match raw.to_ascii_lowercase().as_str() {
                "all" | "*" => {}
                "matched" => q.statuses.push(ContractStatus::Matched),
                "orphan" | "orphans" => q.statuses.push(ContractStatus::Orphan),
                "drift" => q.statuses.push(ContractStatus::Drift),
                "undef" => q.statuses.push(ContractStatus::Undef),
                _ => q.key_contains = Some(raw.to_string()),
            }
        }
    }
    q
}

/// Rename the snapshot epoch in the first line of packed text to `snapshot`.
///
/// `epoch` must name one thing in `pano_query` output: the conversation token. An agent that
/// copied the snapshot number instead could name the conversation of another agent.
fn label_snapshot_in_header(text: &str, snapshot_epoch: u64) -> String {
    let (header, body) = text.split_at(text.find('\n').unwrap_or(text.len()));
    let label = format!("epoch {snapshot_epoch}");
    match header.rfind(&label) {
        Some(at) => format!(
            "{}snapshot {snapshot_epoch}{}{body}",
            &header[..at],
            &header[at + label.len()..]
        ),
        None => text.to_string(),
    }
}

fn format_flow_text(
    res: &FlowResult,
    from: &str,
    to: &str,
    epoch: u64,
    missing: &[String],
    max_chars: usize,
) -> String {
    let mut out = format!(
        "FLOW ({from} ~> {to}, snapshot={epoch}): {} path(s)\n",
        res.paths.len()
    );
    let mut push_line = |line: &str| -> bool {
        if out.len() + line.len() > max_chars {
            if out.len() + 16 <= max_chars {
                out.push_str("... [truncated]\n");
            }
            return false;
        }
        out.push_str(line);
        true
    };
    if !missing.is_empty() && !push_line(&format!("MISSING: {}\n", missing.join(", "))) {
        return out;
    }
    if res.paths.is_empty() {
        let _ = push_line(&format!(
            "{NO_PATH_PREFIX} from `{from}` to `{to}` within {} hop(s)\n",
            FlowOptions::default().max_hops
        ));
    }
    for (idx, p) in res.paths.iter().enumerate() {
        let mut tags = Vec::new();
        if p.has_observed {
            tags.push("[observed]");
        }
        if p.has_cross_tier {
            tags.push("[cross_tier]");
        }
        let tag_str = if tags.is_empty() {
            String::new()
        } else {
            format!(" {}", tags.join(" "))
        };
        if !push_line(&format!("Path #{}{tag_str}:\n", idx + 1)) {
            return out;
        }
        for hop in &p.hops {
            let via = hop
                .via
                .as_deref()
                .map(|v| format!(" via={v}"))
                .unwrap_or_default();
            let guard = hop
                .when_guard
                .as_deref()
                .map(|g| format!(" when={g}"))
                .unwrap_or_default();
            if !push_line(&format!(
                "  {} ({}:{}) --[{}]--> {} ({}:{}){via}{guard}\n",
                hop.from_name,
                hop.from_file,
                hop.from_line,
                hop.edge_kind.as_str(),
                hop.to_name,
                hop.to_file,
                hop.to_line
            )) {
                return out;
            }
        }
    }
    if !res.dynamic_boundaries.is_empty() {
        if !push_line("BOUNDARIES (where the graph stops):\n") {
            return out;
        }
        for b in &res.dynamic_boundaries {
            if !push_line(&format!(
                "  - {}:{} {} ({})\n",
                b.file_path, b.line, b.at_symbol, b.reason
            )) {
                return out;
            }
        }
    }
    out
}

fn format_map_text(res: &MapResult, epoch: u64, max_chars: usize) -> String {
    let mut out = format!(
        "MAP (snapshot={epoch}): {} packages, {} files, {} cycles\n",
        res.packages.len(),
        res.files.len(),
        res.cycles.len()
    );
    for pkg in &res.packages {
        let line = format!(
            "PKG {} ({}, root='{}'): files={} nodes={} R={}\n",
            pkg.name,
            pkg.ecosystem,
            pkg.root_path,
            pkg.file_count,
            pkg.node_count,
            pkg.direct_dependents
        );
        if out.len() + line.len() > max_chars {
            break;
        }
        out.push_str(&line);
    }
    for f in res.files.iter().take(40) {
        let line = format!(
            "  FILE {} ({}, nodes={}, R={})\n",
            f.path, f.language, f.node_count, f.direct_dependents
        );
        if out.len() + line.len() > max_chars {
            break;
        }
        out.push_str(&line);
    }
    out
}

fn format_blast_text(res: &BlastResult, epoch: u64, limit: usize) -> String {
    let mut out = format!(
        "BLAST (epoch={epoch}, depth={}): seeds={} direct_callers={} transitive_callers={} callees={} contract_consumers={} affected_tests={}\n",
        res.depth,
        res.seeds.len(),
        res.direct_callers.len(),
        res.transitive_callers.len(),
        res.callees.len(),
        res.contract_consumers.len(),
        res.affected_tests.len()
    );
    for w in &res.warnings {
        out.push_str(&format!("WARN: {w}\n"));
    }
    for s in &res.seeds {
        out.push_str(&format!(
            "SEED: {} ({}:{}-{})\n",
            s.qualified_name, s.file_path, s.start_line, s.end_line
        ));
    }
    let cap = |len: usize| if limit == 0 { len } else { len.min(limit) };
    let direct_show = cap(res.direct_callers.len());
    for c in &res.direct_callers[..direct_show] {
        out.push_str(&format!(
            "  CALLER(d={}): {} ({}:{})\n",
            c.distance, c.qualified_name, c.file_path, c.start_line
        ));
    }
    if res.direct_callers.len() > direct_show {
        out.push_str(&format!(
            "  MORE: +{} more direct caller(s) omitted by limit={limit} [truncated: {direct_show}/{}] (pass limit: 0 for all {})\n",
            res.direct_callers.len() - direct_show,
            res.direct_callers.len(),
            res.direct_callers.len()
        ));
    }
    let trans_show = cap(res.transitive_callers.len());
    for c in &res.transitive_callers[..trans_show] {
        out.push_str(&format!(
            "  TRANSITIVE(d={}): {} ({}:{})\n",
            c.distance, c.qualified_name, c.file_path, c.start_line
        ));
    }
    if res.transitive_callers.len() > trans_show {
        out.push_str(&format!(
            "  MORE: +{} more transitive caller(s) omitted by limit={limit} [truncated: {trans_show}/{}] (pass limit: 0 for all {})\n",
            res.transitive_callers.len() - trans_show,
            res.transitive_callers.len(),
            res.transitive_callers.len()
        ));
    }
    let cc_show = cap(res.contract_consumers.len());
    for cc in &res.contract_consumers[..cc_show] {
        out.push_str(&format!(
            "  CONTRACT[{}]: {} consumer={}:{}\n",
            cc.contract_type.as_str(),
            cc.key,
            cc.consumer_file,
            cc.consumer_line
        ));
    }
    if res.contract_consumers.len() > cc_show {
        out.push_str(&format!(
            "  MORE: +{} more contract consumer(s) omitted by limit={limit} (pass limit: 0 for all {})\n",
            res.contract_consumers.len() - cc_show,
            res.contract_consumers.len()
        ));
    }
    let tests_show = cap(res.affected_tests.len());
    for t in &res.affected_tests[..tests_show] {
        out.push_str(&format!(
            "  TEST[{:?}]: {} ({})\n",
            t.evidence, t.test_name, t.file_path
        ));
    }
    if res.affected_tests.len() > tests_show {
        out.push_str(&format!(
            "  MORE: +{} more affected test(s) omitted by limit={limit} (pass limit: 0 for all {})\n",
            res.affected_tests.len() - tests_show,
            res.affected_tests.len()
        ));
    }
    out
}

fn format_simulation_text(report: &SimulationReport, epoch: u64, limit: usize) -> String {
    if let Some(reason) = &report.unresolved_reason {
        return format!(
            "ERROR: SIMULATE target not resolved, breaking=unknown (epoch={epoch}): {reason}.\n\
             Nothing was simulated, so this is not a safe result. Find the exact name with `pano_query`, then retry.\n"
        );
    }
    let mut out = format!(
        "SIMULATE (epoch={epoch}, {}us, breaking={}): {}\n",
        report.elapsed_us, report.breaking_label(), report.summary
    );
    for w in &report.warnings {
        out.push_str(&format!("  WARNING: {w}\n"));
    }
    let cap = |len: usize| if limit == 0 { len } else { len.min(limit) };
    let bc_show = cap(report.broken_callers.len());
    for bc in &report.broken_callers[..bc_show] {
        out.push_str(&format!(
            "  BROKEN[{:?}]: {} ({}:{}) — {}\n",
            bc.severity, bc.qualified_name, bc.file_path, bc.line, bc.reason
        ));
    }
    if report.broken_callers.len() > bc_show {
        out.push_str(&format!(
            "  MORE: +{} more broken caller(s) omitted by limit={limit} (pass limit: 0 for all {})\n",
            report.broken_callers.len() - bc_show,
            report.broken_callers.len()
        ));
    }
    let dc_show = cap(report.drifted_contracts.len());
    for dc in &report.drifted_contracts[..dc_show] {
        out.push_str(&format!(
            "  DRIFT[{:?}]: {} {} ({}:{}) — {}\n",
            dc.severity,
            dc.contract_type.as_str(),
            dc.key,
            dc.consumer_file,
            dc.consumer_line,
            dc.reason
        ));
    }
    if report.drifted_contracts.len() > dc_show {
        out.push_str(&format!(
            "  MORE: +{} more drifted contract(s) omitted by limit={limit} (pass limit: 0 for all {})\n",
            report.drifted_contracts.len() - dc_show,
            report.drifted_contracts.len()
        ));
    }
    let col_show = cap(report.name_collisions.len());
    for col in &report.name_collisions[..col_show] {
        out.push_str(&format!(
            "  COLLISION: {} ({}:{})\n",
            col.existing_qualified_name, col.file_path, col.line
        ));
    }
    if report.name_collisions.len() > col_show {
        out.push_str(&format!(
            "  MORE: +{} more collision(s) omitted by limit={limit} (pass limit: 0 for all {})\n",
            report.name_collisions.len() - col_show,
            report.name_collisions.len()
        ));
    }
    let tests_show = cap(report.affected_tests.len());
    for t in &report.affected_tests[..tests_show] {
        out.push_str(&format!(
            "  TEST[{:?}]: {} ({})\n",
            t.evidence, t.test_name, t.file_path
        ));
    }
    if report.affected_tests.len() > tests_show {
        out.push_str(&format!(
            "  MORE: +{} more affected test(s) omitted by limit={limit} (pass limit: 0 for all {})\n",
            report.affected_tests.len() - tests_show,
            report.affected_tests.len()
        ));
    }
    out
}

fn format_tia_text(
    report: &TiaReport,
    target: &str,
    epoch: u64,
    depth: u8,
    missing: bool,
) -> String {
    let mut out = format!(
        "TESTS (target='{target}', epoch={epoch}): {} affected within depth {depth} (observed={}, static={})\n",
        report.affected_tests.len(),
        report.observed_test_count,
        report.static_test_count
    );
    if (missing || report.changed_symbols.is_empty()) && !target.trim().starts_with("diff:") {
        out.push_str(&format!("MISSING: {target}\n"));
    }
    for t in &report.affected_tests {
        let tag = match t.evidence {
            pano_query::TestEvidence::Observed => "[observed]",
            pano_query::TestEvidence::Both => "[observed+static]",
            pano_query::TestEvidence::Static => "[static]",
        };
        out.push_str(&format!(
            "  {tag} {} ({}) hits={} dist={}\n",
            t.test_name, t.file_path, t.hit_count, t.distance
        ));
    }
    out
}

fn format_dead_code_text(report: &DeadCodeReport, epoch: u64, limit: usize) -> String {
    let mut out = format!(
        "DEAD_CODE (epoch={epoch}): {} candidates / {} inspected (referenced={}, excluded_18_buckets={})\n",
        report.dead_symbols.len(),
        report.total_symbols_inspected,
        report.referenced_count,
        report.exclusion_total
    );
    for sym in report.dead_symbols.iter().take(limit) {
        out.push_str(&format!(
            "  DEAD: {} [{}] ({}:{}-{})\n",
            sym.qualified_name,
            sym.kind.as_str(),
            sym.file_path,
            sym.start_line,
            sym.end_line
        ));
    }
    let non_zero: Vec<String> = report
        .exclusions
        .iter()
        .filter(|&(_, &c)| c > 0)
        .map(|(b, c)| format!("{b:?}={c}"))
        .collect();
    if !non_zero.is_empty() {
        out.push_str(&format!("EXCLUSIONS (18 buckets): {}\n", non_zero.join(", ")));
    }
    out
}

fn format_unreachable_text(report: &UnreachableFilesReport, epoch: u64, limit: usize) -> String {
    let mut out = format!(
        "UNREACHABLE_FILES (epoch={epoch}): {} orphan files / {} inspected (roots={}, reachable={})\n",
        report.orphans.len(),
        report.total_files_inspected,
        report.root_files_count,
        report.reachable_files_count
    );
    for o in report.orphans.iter().take(limit) {
        out.push_str(&format!(
            "  ORPHAN: {} (pkg={}, lang={}, nodes={})\n",
            o.path, o.pkg_name, o.language, o.node_count
        ));
    }
    out
}

fn format_contracts_text(report: &ContractsReport, epoch: u64, limit: usize) -> String {
    let mut out = format!(
        "CONTRACTS (epoch={epoch}): {} groups (matched={}, orphan={}, drift={}, undef={}, total_records={})\n",
        report.groups.len(),
        report.matched_count,
        report.orphan_count,
        report.drift_count,
        report.undef_count,
        report.total_records
    );
    for g in report.groups.iter().take(limit) {
        out.push_str(&format!(
            "  [{:?}] {} {} (producers={}, consumers={}, schemas={}, migrations={})\n",
            g.status,
            g.contract_type.as_str(),
            g.key,
            g.producers.len(),
            g.consumers.len(),
            g.schemas.len(),
            g.migrations.len()
        ));
    }
    out
}

fn format_cycles_text(map_res: &MapResult, epoch: u64, limit: usize) -> String {
    let mut out = format!(
        "CYCLES (epoch={epoch}): {} strongly connected component(s)\n",
        map_res.cycles.len()
    );
    for (idx, c) in map_res.cycles.iter().take(limit).enumerate() {
        out.push_str(&format!("  #{}: {}\n", idx + 1, c.files.join(" -> ")));
    }
    out
}

fn format_communities_text(report: &CommunityReport, epoch: u64, limit: usize) -> String {
    let mut out = format!(
        "COMMUNITIES (epoch={epoch}, gamma={:.2}): {} cluster(s), {} active files (isolates={}, barrels={}, splits={}, Q={:.3}, MoJoFM={:.1}%, ARI={:.3})\n",
        report.gamma,
        report.communities.len(),
        report.active_files,
        report.isolates_filtered,
        report.barrels_excluded.len(),
        report.oversized_splits,
        report.modularity,
        report.mojofm_vs_dirs,
        report.ari_vs_dirs
    );
    if !report.barrels_excluded.is_empty() {
        out.push_str(&format!(
            "  BARRELS_EXCLUDED: {}\n",
            report.barrels_excluded.join(", ")
        ));
    }
    for c in report.communities.iter().take(limit) {
        let preview: Vec<&str> = c.files.iter().take(5).map(String::as_str).collect();
        let more = if c.files.len() > 5 {
            format!(" (+{} more)", c.files.len() - 5)
        } else {
            String::new()
        };
        out.push_str(&format!(
            "  #{} [{}] size={} cohesion={:.2}: {}{more}\n",
            c.id,
            c.label,
            c.size,
            c.cohesion,
            preview.join(", ")
        ));
    }
    out
}

fn format_chokepoints_text(report: &ChokepointReport, epoch: u64, limit: usize) -> String {
    let mut out = format!(
        "CHOKEPOINTS (epoch={epoch}): {} chokepoint(s), {} reachable / {} active (pruned={}, roots={})\n",
        report.chokepoints.len(),
        report.reachable_files,
        report.active_files,
        report.unreachable_pruned,
        report.roots.len()
    );
    for cp in report.chokepoints.iter().take(limit) {
        let idom = cp.idom.as_deref().unwrap_or("<root>");
        out.push_str(&format!(
            "  {} dominates={} idom={} in={} out={}\n",
            cp.file, cp.dominated_count, idom, cp.in_degree, cp.out_degree
        ));
    }
    out
}

fn format_bridges_text(report: &BridgeReport, epoch: u64, limit: usize) -> String {
    let mut out = format!(
        "BRIDGES (epoch={epoch}): {} articulation point(s), {} bridge(s), {} active files (isolates={}, components={})\n",
        report.articulation_points.len(),
        report.bridges.len(),
        report.active_files,
        report.isolates_filtered,
        report.connected_components
    );
    for ap in report.articulation_points.iter().take(limit) {
        out.push_str(&format!(
            "  AP {} splits={} degree={}\n",
            ap.file, ap.components_split, ap.degree
        ));
    }
    for (a, b) in report.bridges.iter().take(limit) {
        out.push_str(&format!("  BRIDGE {a} <-> {b}\n"));
    }
    out
}

fn format_health_text(report: &StatusReport) -> String {
    let state_label = match &report.index {
        IndexState::Panograph(_) => "panograph",
        IndexState::LegacyCodegraph(_) => "legacy_codegraph",
        IndexState::NotIndexed => "not_indexed",
    };
    let mut out = format!(
        "HEALTH ({}): state={state_label} epoch={} ignore_fingerprint={} read_only={}\n",
        report.repo_root, report.snapshot_epoch, report.ignore_fingerprint, report.read_only
    );
    match &report.index {
        IndexState::Panograph(pano) => {
            if let Some(ref stats) = pano.graph_stats {
                out.push_str(&format!(
                    "  GRAPH: epoch={} files={} nodes={} edges={} packages={}\n",
                    pano.manifest.epoch, stats.file_count, stats.node_count, stats.edge_count, stats.pkg_count
                ));
            }
            if let Some(delta) = &pano.delta_stats {
                out.push_str(&format!(
                    "  DELTA: seq={} added={} tombstoned={}\n",
                    delta.seq, delta.added, delta.tombstoned
                ));
            }
            if report.worktree_overlay {
                out.push_str(&format!("  worktree_overlay: true overlay_present={}\n", pano.overlay_present));
            }
        }
        IndexState::LegacyCodegraph(leg) => {
            out.push_str(&format!(
                "  LEGACY_V18: schema_v={} files={} nodes={} edges={}\n",
                leg.schema_version, leg.file_count, leg.node_count, leg.edge_count
            ));
        }
        IndexState::NotIndexed => {
            out.push_str("  HINT: Ask the user before running `pano init` (`pano index`) to build `.panograph/`.\n");
        }
    }
    out.push_str(&format!(
        "  IGNORE_SOURCES: {}\n",
        report.active_ignore_sources.len()
    ));
    out
}

fn parse_mcp_hits(text: &str) -> Option<usize> {
    let first = text.lines().next().unwrap_or_default();
    if first.starts_with("PANO:") {
        // `PANO: find '...' | 12 match(es) · ...`
        if let Some(idx) = first.find(" match(es)") {
            let before = &first[..idx];
            if let Some(num_str) = before.split_whitespace().last() {
                if let Ok(n) = num_str.parse::<usize>() {
                    return Some(n);
                }
            }
        }
    }
    if text.starts_with("BLAST:") {
        if let Some(idx) = first.find(" seed(s)") {
            let before = first[..idx].trim_end();
            let digits: String = before
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            if let Ok(n) = digits.parse::<usize>() {
                return Some(n);
            }
        }
    }
    if text.starts_with("CONTRACTS:") {
        if let Some(idx) = first.find(" group(s)") {
            let before = &first[..idx];
            if let Some(num_str) = before.split_whitespace().last() {
                if let Ok(n) = num_str.parse::<usize>() {
                    return Some(n);
                }
            }
        }
    }
    if text.contains("0 match(es)") || text.contains("no matches found") || text.contains("MISSING:") {
        return Some(0);
    }
    None
}

fn parse_mcp_freshness(text: &str) -> Option<String> {
    let first = text.lines().next().unwrap_or_default();
    if first.contains("[not synced]") || first.contains("not_synced") {
        Some("not_synced".to_string())
    } else if first.contains("[ro]") || first.contains("[legacy") {
        Some("ro".to_string())
    } else if first.contains("[stale]") {
        Some("stale".to_string())
    } else if first.contains("[synced") || first.contains("[delta") {
        Some("delta".to_string())
    } else if first.contains("[fresh]") {
        Some("fresh".to_string())
    } else {
        None
    }
}
