//! Full index, Salsa/DBSP incremental sync, Bit-31 worktree overlay, and portable
//! `.tar.zst` snapshot orchestrator (`pano-resolve::pipeline`).
//!
//! Entry points:
//! - [`index_project`]: full D1 index (`panograph.db` + `snapshots/graph.<epoch>.cg` +
//!   `current.manifest` + optional portable `.tar.zst` bundle).
//! - [`sync_project`]: live incremental sync (fast `<1 ms` no-op, Salsa/DBSP `delta.cg`
//!   for `1..=32` dirty files & `<=512 KB`, or atomic compaction to `graph.<epoch+1>.cg` + GC).
//! - [`sync_worktree_overlay`]: linked-worktree Bit-31 `overlay.cg` pinned via hardlink to
//!   main's immutable `graph.<epoch>.cg` without mutating main.
//! - [`open_stacked_graph`]: convenience reader opening the active `StackedGraph` for either a
//!   main checkout or a linked worktree.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use pano_contracts::{
    ContractEngine, ContractRole, DependencySet, EmittedContract, FileFacts, PackRegistry,
};
use pano_core::{
    BatchNodeInput, ContractKind, EdgeFlags, EdgeKind, EffectiveConfig, FileId, IdNamespace,
    NodeId, NodeIdAllocator, NodeKind, PackageId, VersionEnvelope, candidate_node_id,
    semantic_hash_128, validate_repo_rel_path,
};
use pano_extract::{
    ExtractError, ExtractedFile, ExtractedRef, TsQuerySet, extract_batch_parallel_with_queries,
    extract_file_with_queries, is_supported_path, is_supported_path_with_toml,
};
use pano_storage::cg_format::{NODE_FLAG_DEFAULT_EXPORT, NODE_FLAG_EXPORTED, NODE_FLAG_TEST};
use pano_storage::manifest::{CURRENT_MANIFEST_FILE, OVERLAY_META_FILE, WORKTREE_MANIFEST_FILE};
use pano_storage::{
    CgSnapshot, CgSnapshotBuilder, CsrEdgeInput, CurrentManifest, DeltaGraph, DeltaGraphBuilder,
    DualRootMapper, EdgeRow, FileBm25Stats, FileRecord, NodeRecord, NodeRow, OverlayMeta,
    PackageRecord, PanoDb, PortablePackOptions, RoOpenOptions, StackedGraph, WorktreeManifest,
    WriteLock, ensure_index_dir, gc_old_snapshots, guard_write_access, open_db_ro, open_db_rw,
    pack_portable_snapshot, pin_worktree_base, pin_worktree_delta,
};
use pano_workspace::{
    DiscoveredPackage, IgnoreStack, IgnoreStackOptions, NestedRepoEntry, PackageEcosystem,
    ResolvedIndex, discover_packages_for_umbrella, discover_repo, resolve_index_root,
};
use rayon::prelude::*;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use xxhash_rust::xxh3::xxh3_64;

use crate::aliases::WorkspaceTsAliases;
use crate::package_links::PackageLinks;
use crate::impact::{WorkspaceFiles, affected_files};
use crate::incremental::{
    FileInterfaceHash, build_cumulative_delta, compute_dirty_plan, compute_interface_hash,
};
use crate::passes::{
    AllocatedSymbol, MAX_REEXPORT_DEPTH, add_imported_dependencies, PathOnlyIndex, ResolutionOutput, ResolutionStats,
    ResolveScope, ResolvedEdge, ResolvedFileInput, discover_dependencies, extract_file_receiver_type_hints,
    is_barrel_file, is_hard_negative_ref, is_js_ts_family, is_test_file, package_inits, is_test_rel_path, is_type_node_kind,
    StoredContractNodes, exported_name, owner_name_from_qname, path_container_names, resolve_workspace_with_allocator,
    split_last_path_symbol,
};
use crate::receiver::{may_name_type, names_type, receiver_tail};
use crate::source_facts::SourceFacts;
use crate::surface_codec::{PersistedFileSurface, decode_surface, encode_surface};
use crate::synthesizers::keys::{self, ChangedSource};
use crate::synthesizers::route_keys::{self, RoutePlan};
use crate::synthesizers::{Anchors, add_uses, add_uses_to_files};
use crate::{ResolveError, Result, hex_decode, hex_encode, language_name, language_to_u8};

/// Maximum number of dirty files before `sync_project` compacts into `graph.<epoch+1>.cg`.
pub const MAX_INCREMENTAL_DIRTY_FILES: usize = 32;

/// Candidates of one class that a snapshot slice keeps for a name with many definitions. An
/// ambiguous reference reports at most 8 candidates, and the caller itself never counts.
const MAX_HITS_PER_CLASS: usize = 9;

/// Largest add/modify set that is resolved against a snapshot slice when interfaces changed.
pub const MAX_SCOPED_CHANGED_FILES: usize = 16;

/// Maximum serialized `delta.cg` payload size (`512 KiB`) before `sync_project` compacts.
pub const MAX_DELTA_BYTES: usize = 512 * 1024;

const META_INTERFACE_HASHES: &str = "interface_hashes";
const META_DELTA_TOUCHED_FILES: &str = "delta_touched_files";
/// What each package could link when the edges were resolved ([`PackageLinks::fingerprint`]).
const META_PACKAGE_LINKS: &str = "package_links";
/// Combined fingerprint of packages, links, `tsconfig`/`jsconfig` aliases, and manifest-declared
/// framework packs (`package.json`, `Cargo.toml`, `pyproject.toml`, `.panograph/frameworks/*.toml`).
const META_WORKSPACE_CONFIG: &str = "workspace_config_fingerprint";
/// Framework packs that the workspace activates. Written together with the rows of
/// [`route_keys`]; an index without it is from a version that did not track them.
const META_ACTIVE_PACKS: &str = "active_packs";
/// JSON array of [`NestedRepoEntry`] discovered under an umbrella polyrepo root.
pub const META_NESTED_REPOS: &str = "nested_repos";
pub const META_TOML_INDEX_MODE: &str = "toml_index_mode";
/// JSON map of `nested_prefix -> config_fingerprint` so prefix-mapped worktree overlays
/// detect child config changes without re-extracting untouched sibling repositories.
const META_REPO_CONFIG_FPS: &str = "repo_config_fingerprints";
/// Inputs of the last worktree overlay, so that a sync without changes can stop early.
const OVERLAY_STATE_FILE: &str = "overlay.state";

/// Options controlling [`index_project`].
#[derive(Debug, Clone)]
pub struct IndexOptions {
    /// If set, pack and validate a portable `.tar.zst` commit-keyed snapshot bundle here.
    pub portable_out: Option<PathBuf>,
    /// Zstd compression level (`1..=19`, default `3`) used when `portable_out` is set.
    pub portable_compression_level: i32,
    /// Optional explicit dependency names to activate framework packs.
    pub extra_deps: Vec<String>,
    /// Optional explicit commit SHA override (`pano index --commit <sha>`).
    pub commit_oid_override: Option<String>,
}

impl Default for IndexOptions {
    fn default() -> Self {
        Self {
            portable_out: None,
            portable_compression_level: 3,
            extra_deps: Vec::new(),
            commit_oid_override: None,
        }
    }
}

/// Summary of an exported portable `.tar.zst` snapshot bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableBundleSummary {
    pub path: PathBuf,
    pub graph_filename: String,
    pub compressed_bytes: u64,
}

/// Full report returned by [`index_project`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexReport {
    pub repo_root: PathBuf,
    pub panograph_dir: PathBuf,
    pub epoch: u64,
    pub nonce: u64,
    pub files_indexed: usize,
    pub files_skipped: usize,
    pub files_excluded: u64,
    pub packages_discovered: usize,
    pub nodes_count: usize,
    pub edges_count: usize,
    pub contracts_count: usize,
    pub contract_links_count: usize,
    pub unresolved_refs_count: usize,
    pub resolution_stats: ResolutionStats,
    pub ignore_fingerprint: String,
    pub repo_fingerprint: String,
    pub base_commit_oid: String,
    pub portable_bundle: Option<PortableBundleSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nested_repos: Vec<NestedRepoEntry>,
    #[serde(default)]
    pub pruned_worktrees: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignored_nested_repos: Vec<String>,
    pub elapsed_ms: u64,
}

/// Options controlling [`sync_project`].
#[derive(Debug, Clone, Default)]
pub struct SyncOptions {
    /// Force full compaction to `graph.<epoch+1>.cg` even when dirty files `<= 32`.
    pub force_compact: bool,
    /// Optional explicit dependency names to activate framework packs.
    pub extra_deps: Vec<String>,
    /// Optional timeout when acquiring `.panograph/write.lock`. `None` blocks until acquired;
    /// `Some(d)` returns `StorageError::LockHeld` if another writer holds the lock past `d`.
    pub lock_timeout: Option<std::time::Duration>,
}

/// Execution mode chosen by [`sync_project`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    /// Zero dirty files and unchanged ignore fingerprint (`<1 ms` fast path).
    NoOp,
    /// Salsa/DBSP incremental update written to `delta.<epoch>.<seq>.cg` + SQLite WAL.
    IncrementalDelta,
    /// Atomic compaction into `graph.<epoch+1>.cg` + GC of snapshots `< epoch - 1`.
    Compacted,
    /// No existing index was present; performed a fresh [`index_project`].
    FullIndexFallback,
}

/// Report returned by [`sync_project`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncReport {
    pub mode: SyncMode,
    pub epoch: u64,
    pub delta_seq: u32,
    pub added_files: usize,
    pub modified_files: usize,
    pub deleted_files: usize,
    pub early_cutoff_files: usize,
    pub re_resolved_files: usize,
    pub ignore_fingerprint_changed: bool,
    pub delta_bytes: usize,
    pub gc_removed_count: usize,
    pub elapsed_ms: u64,
}

/// Report returned by [`sync_worktree_overlay`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayReport {
    pub worktree_root: PathBuf,
    pub main_root: PathBuf,
    pub base_epoch: u64,
    pub base_nonce: u64,
    pub overlay_seq: u32,
    pub changed_files: usize,
    pub deleted_files: usize,
    pub overlay_nodes: usize,
    pub overlay_edges: usize,
    pub tombstoned_nodes: usize,
    pub pinned_base_path: PathBuf,
    pub overlay_path: PathBuf,
    pub elapsed_ms: u64,
}

/// Compute a deterministic, order-independent [`FileId`] in `[1 ..= 0x7FFF_FFFF]` from a
/// canonical repo-relative POSIX path, probing linearly only if `occupied` already contains
/// that raw ID for a different path.
#[must_use]
pub fn deterministic_file_id(rel_path: &str, occupied: &HashSet<u32>) -> FileId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"pano.file.v1\0");
    hasher.update(rel_path.as_bytes());
    let digest = hasher.finalize();
    let b = digest.as_bytes();
    let low31 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) & NodeId::BASE_MAX;
    let mut cand = if low31 == 0 { 1 } else { low31 };
    while occupied.contains(&cand) {
        cand = if cand >= NodeId::BASE_MAX { 1 } else { cand + 1 };
    }
    FileId(cand)
}

/// Run a complete deterministic D1 index of `repo_root`:
/// acquires OS `flock`, discovers checkout/packages/5-layer ignore stack, extracts files in
/// parallel (`rayon`), allocates deterministic `NodeId`s, runs the 5-pass typed resolver +
/// `ContractEngine`, writes canonical `panograph.db` + 64-byte-aligned `graph.<epoch>.cg` +
/// atomic `current.manifest`, GCs obsolete epochs, and optionally packs a portable `.tar.zst`.
pub fn index_project(
    repo_root: &Path,
    config: &EffectiveConfig,
    opts: &IndexOptions,
) -> Result<IndexReport> {
    let started = Instant::now();
    let canonical_root = fs::canonicalize(repo_root)?;
    let panograph_dir = canonical_root.join(".panograph");
    ensure_index_dir(&panograph_dir)?;

    let _lock = WriteLock::acquire(&panograph_dir)?;

    // Enforce Class 4 newer-index refusal before mutating any existing state.
    let manifest_path = panograph_dir.join(CURRENT_MANIFEST_FILE);
    let current_env = VersionEnvelope::current();
    let prev_epoch = if manifest_path.exists() {
        let disk = CurrentManifest::read_from(&manifest_path)?;
        let _class = guard_write_access(&disk.version_envelope, &current_env)?;
        disk.epoch
    } else {
        0
    };
    let new_epoch = prev_epoch.saturating_add(1);

    // 1. Discover git checkout, single-pass 5-layer ignore walk, and umbrella-aware packages.
    let discovery = discover_repo(&canonical_root)?;
    let ignore_opts = IgnoreStackOptions::from_effective_config(config);
    let (ignore_stack, mut walk) =
        IgnoreStack::build_and_walk(&canonical_root, discovery.common_dir(), ignore_opts)?;
    let nested_repo_prefixes: Vec<String> = walk
        .nested_repos
        .iter()
        .map(|r| r.prefix.clone())
        .collect();
    let packages = normalize_packages(
        &canonical_root,
        discover_packages_for_umbrella(&canonical_root, &walk.nested_repos, Some(&ignore_stack))?,
    );
    let ignore_fp = ignore_stack.fingerprint_loaded_sources();
    let ignore_fp_hex = hex_encode(&ignore_fp);

    // 2 + 3. Pre-filter supported extensions BEFORE `fs::read`, then read + extract in parallel
    // using `rayon` (zero `bytes.clone()`, zero I/O on unsupported assets!).
    let mut supported_paths: Vec<&str> = Vec::with_capacity(walk.files.len());
    let mut files_skipped: usize = 0;
    let toml_mode = config.index.toml;
    for rel_path in &walk.files {
        if is_supported_path_with_toml(rel_path, toml_mode) {
            supported_paths.push(rel_path.as_str());
        } else {
            files_skipped += 1;
        }
    }

    enum ReadExtractOutcome {
        Ok {
            size: i64,
            modified_at: i64,
            source_bytes: Vec<u8>,
            extracted: Box<ExtractedFile>,
            interface_hash: FileInterfaceHash,
        },
        Skip,
        IgnoreNonFile,
    }

    let queries = project_queries_with_repos(&canonical_root, &nested_repo_prefixes)?;
    let parallel_outcomes: Vec<ReadExtractOutcome> = supported_paths
        .par_iter()
        .map(|&rel_path| {
            let abs = canonical_root.join(rel_path);
            let Ok(meta) = fs::metadata(&abs) else {
                return ReadExtractOutcome::Skip;
            };
            if !meta.is_file() {
                return ReadExtractOutcome::IgnoreNonFile;
            }
            let Ok(bytes) = fs::read(&abs) else {
                return ReadExtractOutcome::Skip;
            };
            let modified_at = metadata_mtime_ns(&meta);
            let size = i64::try_from(bytes.len()).unwrap_or(i64::MAX);
            match extract_file_with_queries(rel_path, &bytes, &queries) {
                Ok(extracted) => {
                    let interface_hash = compute_interface_hash(&extracted);
                    ReadExtractOutcome::Ok {
                        size,
                        modified_at,
                        source_bytes: bytes,
                        extracted: Box::new(extracted),
                        interface_hash,
                    }
                }
                Err(
                    ExtractError::UnsupportedFile { .. }
                    | ExtractError::InvalidUtf8 { .. }
                    | _,
                ) => ReadExtractOutcome::Skip,
            }
        })
        .collect();

    struct ExtractedIndexedFile {
        file_id: FileId,
        pkg_id: PackageId,
        size: i64,
        modified_at: i64,
        source_bytes: Vec<u8>,
        extracted: ExtractedFile,
        interface_hash: FileInterfaceHash,
    }

    let mut occupied_fids: HashSet<u32> = HashSet::with_capacity(supported_paths.len());
    let mut indexed_files: Vec<ExtractedIndexedFile> = Vec::with_capacity(supported_paths.len());
    for outcome in parallel_outcomes {
        match outcome {
            ReadExtractOutcome::Ok {
                size,
                modified_at,
                source_bytes,
                extracted,
                interface_hash,
            } => {
                let extracted = *extracted;
                let fid = deterministic_file_id(&extracted.rel_path, &occupied_fids);
                occupied_fids.insert(fid.raw());
                let pkg_id = assign_package_id(&packages, &extracted.rel_path);
                indexed_files.push(ExtractedIndexedFile {
                    file_id: fid,
                    pkg_id,
                    size,
                    modified_at,
                    source_bytes,
                    extracted,
                    interface_hash,
                });
            }
            ReadExtractOutcome::Skip => {
                files_skipped += 1;
            }
            ReadExtractOutcome::IgnoreNonFile => {}
        }
    }

    // 4. Deterministic semantic-hash `NodeId` allocation (`NodeIdAllocator::new_base()`).
    let mut allocator = NodeIdAllocator::new_base();
    let mut resolved_inputs: Vec<ResolvedFileInput> = allocate_files_symbols(
        &mut allocator,
        &indexed_files
            .iter()
            .map(|f| AllocInput {
                file_id: f.file_id,
                pkg_id: f.pkg_id,
                extracted: &f.extracted,
                source: &f.source_bytes,
            })
            .collect::<Vec<_>>(),
        &Anchors::default(),
    );
    let mut anchors = Anchors::default();
    for file in &resolved_inputs {
        anchors.add_definitions(&file.source.synth);
    }
    let source_by_fid: HashMap<FileId, &[u8]> = indexed_files
        .iter()
        .map(|f| (f.file_id, f.source_bytes.as_slice()))
        .collect();
    add_uses_to_files(&mut resolved_inputs, &anchors, |f| {
        source_by_fid.get(&f.file_id).copied()
    });
    // Free duplicate extracted AST/ref/facts buffers BEFORE Pass 1-5 resolution peaks (`K4` RSS).
    drop(source_by_fid);
    drop(anchors);
    for f in &mut indexed_files {
        f.extracted.nodes = Vec::new();
        f.extracted.refs = Vec::new();
        f.extracted.file_facts = pano_contracts::FileFacts::default();
    }

    // 5. Run the 5-pass typed resolver + Pass 4 `ContractEngine`.
    let resolution = resolve_workspace_with_allocator(
        &canonical_root,
        &packages,
        &resolved_inputs,
        &opts.extra_deps,
        &ResolveScope {
            repo_prefixes: &nested_repo_prefixes,
            ..ResolveScope::default()
        },
        &mut allocator,
    )?;

    let mut synth_by_fid: HashMap<FileId, Vec<&AllocatedSymbol>> = HashMap::new();
    for sym in &resolution.synthesized_nodes {
        synth_by_fid.entry(sym.file_id).or_default().push(sym);
    }

    // 6. Write canonical `panograph.db` inside one transaction.
    let db_path = panograph_dir.join("panograph.db");
    if db_path.exists() {
        let _ = fs::remove_file(&db_path);
        let _ = fs::remove_file(panograph_dir.join("panograph.db-wal"));
        let _ = fs::remove_file(panograph_dir.join("panograph.db-shm"));
    }
    let db = open_db_rw(&db_path)?;
    let now_secs = unix_timestamp_secs();

    let repo_fp_hex = discovery.repo_fingerprint_hex();
    let commit_oid_str = opts
        .commit_oid_override
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| discovery.head_oid.clone())
        .unwrap_or_default();
    let commit_oid_20 = parse_commit_oid_20(&commit_oid_str);
    let nonce = derive_snapshot_nonce(new_epoch, &discovery.repo_fingerprint, &ignore_fp);

    let mut iface_map: BTreeMap<u32, String> = BTreeMap::new();
    for f in &indexed_files {
        iface_map.insert(f.file_id.raw(), hex_encode(&f.interface_hash));
    }

    // Pre-encode canonical `PersistedFileSurface` blobs in parallel via `rayon` before the SQLite TX.
    let encoded_surfaces: Vec<(FileId, Vec<u8>)> = resolved_inputs
        .par_iter()
        .map(|resolved| {
            let surface = PersistedFileSurface::from_resolved(resolved);
            encode_surface(&surface).map(|blob| (resolved.file_id, blob))
        })
        .collect::<Result<Vec<_>>>()?;

    db.begin_bulk_load()?;
    {
        let tx = DbTxGuard::begin(&db)?;
        db.conn().execute("DELETE FROM packages", [])?;
        for pkg in &packages {
            db.upsert_package(&PackageRecord {
                pkg_id: pkg.id,
                name: pkg.name.clone(),
                root_path: pkg.root_path.clone(),
                ecosystem: pkg.ecosystem.as_str().to_owned(),
                manifest_rel: pkg.manifest_rel.clone(),
                flags: 0,
            })?;
        }

        for (file_meta, resolved) in indexed_files.iter().zip(resolved_inputs.iter()) {
            let extra_nodes = synth_by_fid
                .get(&file_meta.file_id)
                .map_or(&[][..], Vec::as_slice);
            let total_file_nodes = resolved.nodes.len().saturating_add(extra_nodes.len());
            db.upsert_file(&FileRecord {
                file_id: file_meta.file_id,
                path: file_meta.extracted.rel_path.clone(),
                pkg_id: file_meta.pkg_id,
                content_hash: file_meta.extracted.content_hash.to_vec(),
                git_blob_oid: None,
                language: resolved.lang_code,
                size: file_meta.size,
                modified_at: file_meta.modified_at,
                indexed_at: now_secs,
                node_count: u32::try_from(total_file_nodes).unwrap_or(u32::MAX),
                flags: 0,
                errors: if file_meta.extracted.warnings.is_empty() {
                    None
                } else {
                    Some(file_meta.extracted.warnings.join("\n"))
                },
                scip_doc_hash: None,
            })?;

            for sym in &resolved.nodes {
                db.upsert_node(&symbol_to_node_row(sym))?;
            }
            for sym in extra_nodes {
                db.upsert_node(&symbol_to_node_row(sym))?;
            }

            insert_file_fts_and_bm25_stats(
                &db,
                resolved.file_id,
                &resolved.rel_path,
                resolved.is_test_file,
                &resolved.file_facts,
                resolved
                    .nodes
                    .iter()
                    .chain(extra_nodes.iter().copied())
                    .map(|n| (n.kind, n.name.as_str(), n.signature.as_deref(), n.docstring.as_deref())),
                &file_meta.source_bytes,
            )?;
        }

        // Persist canonical `PersistedFileSurface` blobs for exact O(1) incremental hydration.
        for (fid, blob) in encoded_surfaces {
            db.upsert_file_surface(fid, &blob)?;
        }

        // Persist `nid_collisions` for exact incremental allocator replay.
        {
            let mut cstmt = db.conn().prepare_cached(
                "INSERT OR REPLACE INTO nid_collisions (raw_hash128, nid) VALUES (?1, ?2)",
            )?;
            for (&raw_hash, &nid) in allocator.collisions() {
                cstmt.execute(params![raw_hash.as_slice(), i64::from(nid.raw())])?;
            }
        }

        persist_resolution_outputs(&db, &resolution)?;
        for (&fid, dep_hashes) in &resolution.file_deps {
            db.replace_file_deps(fid, dep_hashes)?;
        }

        db.set_version_envelope(&current_env)?;
        db.set_metadata("ignore_fingerprint", &ignore_fp_hex)?;
        db.set_metadata("ignore_excluded_count", &walk.excluded_count.to_string())?;
        db.set_metadata("repo_fingerprint", &repo_fp_hex)?;
        db.set_metadata("base_commit_oid", &commit_oid_str)?;
        db.set_metadata(META_INTERFACE_HASHES, &serde_json::to_string(&iface_map)?)?;
        db.set_metadata(META_DELTA_TOUCHED_FILES, "[]")?;
        let (_ws_pkgs, ws_cfg_fp) = compute_workspace_config_fingerprint_with_repos(
            &canonical_root,
            &walk.files,
            &opts.extra_deps,
            &walk.nested_repos,
            Some(&ignore_stack),
        )?;
        let repo_cfg_fps = compute_per_repo_config_fps(
            &canonical_root,
            &walk.files,
            &walk.nested_repos,
            Some(&ignore_stack),
        );
        db.set_metadata(
            META_PACKAGE_LINKS,
            &PackageLinks::load(&canonical_root, &packages).fingerprint(),
        )?;
        db.set_metadata(META_WORKSPACE_CONFIG, &ws_cfg_fp)?;
        db.set_metadata(META_TOML_INDEX_MODE, config.index.toml.as_str())?;
        db.set_metadata(META_NESTED_REPOS, &serde_json::to_string(&walk.nested_repos)?)?;
        db.set_metadata(META_REPO_CONFIG_FPS, &serde_json::to_string(&repo_cfg_fps)?)?;
        keys::persist(
            &db,
            resolved_inputs.iter().map(|f| (f.file_id, f.source.synth.as_slice())),
        )?;
        route_keys::persist_all(&db, resolved_inputs.iter().map(|f| &f.file_facts))?;
        db.set_metadata(META_ACTIVE_PACKS, &serde_json::to_string(&resolution.active_pack_ids)?)?;

        tx.commit()?;
    }
    db.finish_bulk_load()?;

    // Release transient Pass 1–5 extraction/resolution structures BEFORE snapshot compilation
    // so peak RSS stays minimal while building `graph.<epoch>.cg` (W1.4 memory hygiene).
    let files_indexed_count = indexed_files.len();
    let files_excluded_count = walk.excluded_count;
    let packages_discovered_count = packages.len();
    let contracts_count = resolution.contracts.len();
    let contract_links_count = resolution.contract_links.len();
    let unresolved_refs_count = resolution.unresolved_refs.len();
    let resolution_stats = resolution.stats.clone();
    drop(synth_by_fid);
    drop(iface_map);
    drop(indexed_files);
    drop(resolved_inputs);
    drop(resolution);
    drop(allocator);
    let nested_repos_out = std::mem::take(&mut walk.nested_repos);
    let pruned_worktrees_out = walk.pruned_worktrees;
    let ignored_nested_repos_out = std::mem::take(&mut walk.ignored_nested_repos);
    drop(walk);
    drop(packages);

    // 7. Compile `snapshots/graph.<epoch>.cg` atomically & verify it opens cleanly.
    let snap_input = db.export_snapshot_input(
        new_epoch,
        nonce,
        discovery.repo_fingerprint,
        commit_oid_20,
    )?;
    let nodes_count = snap_input.nodes.len();
    let edges_count = snap_input.edges.len();

    let snapshots_dir = panograph_dir.join("snapshots");
    fs::create_dir_all(&snapshots_dir)?;
    let graph_path = snapshots_dir.join(format!("graph.{new_epoch}.cg"));
    let _header = CgSnapshotBuilder::write_atomic(&snap_input, &graph_path)?;
    let _verified = CgSnapshot::open(&graph_path)?;

    // 8. Atomically flip `.panograph/current.manifest` and GC obsolete epochs.
    let manifest = CurrentManifest {
        version_envelope: current_env,
        repo_fingerprint: repo_fp_hex.clone(),
        base_commit_oid: commit_oid_str.clone(),
        epoch: new_epoch,
        nonce,
        delta_seq: 0,
        db_wal_gen: 1,
    };
    manifest.write_atomic(&manifest_path)?;
    let _gc = gc_old_snapshots(&panograph_dir, new_epoch)?;

    // Drop RW DB handle cleanly before portable packing opens RO handle.
    drop(db);

    // 9. Optional portable `.tar.zst` commit-keyed snapshot bundle.
    let portable_bundle = if let Some(out_path) = opts.portable_out.as_deref() {
        let pack_opts = PortablePackOptions {
            compression_level: opts.portable_compression_level,
        };
        let meta = pack_portable_snapshot(&panograph_dir, out_path, &pack_opts)?;
        Some(PortableBundleSummary {
            path: out_path.to_path_buf(),
            graph_filename: meta.graph_filename,
            compressed_bytes: meta.compressed_bytes,
        })
    } else {
        None
    };

    Ok(IndexReport {
        repo_root: canonical_root,
        panograph_dir,
        epoch: new_epoch,
        nonce,
        files_indexed: files_indexed_count,
        files_skipped,
        files_excluded: files_excluded_count,
        packages_discovered: packages_discovered_count,
        nodes_count,
        edges_count,
        contracts_count,
        contract_links_count,
        unresolved_refs_count,
        resolution_stats,
        ignore_fingerprint: ignore_fp_hex,
        repo_fingerprint: repo_fp_hex,
        base_commit_oid: commit_oid_str,
        portable_bundle,
        nested_repos: nested_repos_out,
        pruned_worktrees: pruned_worktrees_out,
        ignored_nested_repos: ignored_nested_repos_out,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

/// Synchronize an existing `.panograph/` index with the live working tree:
/// - `0` changes -> fast `<1 ms` [`SyncMode::NoOp`].
/// - `1..=32` dirty files and delta `<= 512 KiB` -> Salsa early-cutoff + DBSP Z-set
///   [`SyncMode::IncrementalDelta`] updating `panograph.db` WAL + `delta.<epoch>.<seq>.cg` +
///   atomic `current.manifest`.
/// - `>32` dirty files or delta `> 512 KiB` (or `opts.force_compact`) -> atomic compaction into
///   `graph.<epoch+1>.cg` + GC of `< epoch - 1` ([`SyncMode::Compacted`]).
/// - Tracks live `ignore_fingerprint` changes, tombstoning newly ignored files and indexing
///   newly un-ignored files automatically.
pub fn sync_project(
    repo_root: &Path,
    config: &EffectiveConfig,
    opts: &SyncOptions,
) -> Result<SyncReport> {
    let started = Instant::now();
    let canonical_root = fs::canonicalize(repo_root)?;
    let panograph_dir = canonical_root.join(".panograph");
    let manifest_path = panograph_dir.join(CURRENT_MANIFEST_FILE);
    let db_path = panograph_dir.join("panograph.db");

    let full_index = || -> Result<SyncReport> {
        let idx_report = index_project(
            &canonical_root,
            config,
            &IndexOptions {
                portable_out: None,
                portable_compression_level: 3,
                extra_deps: opts.extra_deps.clone(),
                commit_oid_override: None,
            },
        )?;
        Ok(SyncReport {
            mode: SyncMode::FullIndexFallback,
            epoch: idx_report.epoch,
            delta_seq: 0,
            added_files: idx_report.files_indexed,
            modified_files: 0,
            deleted_files: 0,
            early_cutoff_files: 0,
            re_resolved_files: idx_report.files_indexed,
            ignore_fingerprint_changed: true,
            delta_bytes: 0,
            gc_removed_count: 0,
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        })
    };
    if !manifest_path.exists() || !db_path.exists() {
        return full_index();
    }

    ensure_index_dir(&panograph_dir)?;
    let lock = match opts.lock_timeout {
        Some(timeout) => WriteLock::acquire_timeout(&panograph_dir, timeout)?,
        None => WriteLock::acquire(&panograph_dir)?,
    };
    let manifest = CurrentManifest::read_from(&manifest_path)?;
    let current_env = VersionEnvelope::current();
    let _class = guard_write_access(&manifest.version_envelope, &current_env)?;

    let db = open_db_rw(&db_path)?;
    if manifest.version_envelope.db_schema_ver < pano_core::CURRENT_DB_SCHEMA_VER
        || manifest.version_envelope.cg_format_ver < pano_core::CURRENT_CG_FORMAT_VER
    {
        drop(db);
        drop(lock);
        return full_index();
    }
    let Some(active_packs) = load_active_packs(&db)? else {
        drop(db);
        drop(lock);
        return full_index();
    };
    let discovery = discover_repo(&canonical_root)?;
    let ignore_opts = IgnoreStackOptions::from_effective_config(config);
    let toml_mode = config.index.toml;
    let (ignore_stack, walk) = IgnoreStack::build_and_walk_filtered(
        &canonical_root,
        discovery.common_dir(),
        ignore_opts,
        |p| is_supported_path_with_toml(p, toml_mode),
    )?;
    let new_ignore_fp = ignore_stack.fingerprint_loaded_sources();
    let new_ignore_fp_hex = hex_encode(&new_ignore_fp);
    let old_ignore_fp_hex = db
        .get_metadata("ignore_fingerprint")?
        .unwrap_or_default();
    let ignore_fp_changed = new_ignore_fp_hex != old_ignore_fp_hex;

    // Load currently indexed files from `panograph.db`.
    #[derive(Debug, Clone)]
    struct TrackedFile {
        file_id: FileId,
        path: String,
        pkg_id: PackageId,
        language: u8,
        content_hash: Vec<u8>,
        size: i64,
        modified_at: i64,
    }
    let mut tracked_by_path: HashMap<String, TrackedFile> = HashMap::new();
    let mut occupied_fids: HashSet<u32> = HashSet::new();
    {
        let mut stmt = db.conn().prepare_cached(
            "SELECT file_id, path, pkg_id, language, content_hash, size, modified_at FROM files",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(TrackedFile {
                file_id: FileId(r.get::<_, u32>(0)?),
                path: r.get::<_, String>(1)?,
                pkg_id: PackageId(r.get::<_, u32>(2)?),
                language: r.get::<_, u8>(3)?,
                content_hash: r.get::<_, Vec<u8>>(4)?,
                size: r.get::<_, i64>(5)?,
                modified_at: r.get::<_, i64>(6)?,
            })
        })?;
        for row in rows {
            let tf = row?;
            occupied_fids.insert(tf.file_id.raw());
            tracked_by_path.insert(tf.path.clone(), tf);
        }
    }
    if !tracked_by_path.is_empty() && db.count_file_surfaces()? < tracked_by_path.len() {
        drop(db);
        drop(lock);
        return full_index();
    }

    let walked_set: HashSet<&str> = walk.files.iter().map(String::as_str).collect();

    // Detect deleted or newly-ignored files.
    let mut deleted_files: Vec<TrackedFile> = tracked_by_path
        .values()
        .filter(|tf| !walked_set.contains(tf.path.as_str()))
        .cloned()
        .collect();
    deleted_files.sort_by(|a, b| a.path.cmp(&b.path));

    // Detect added (or newly un-ignored) and modified files:
    // 1. Pre-filter by `is_supported_path` BEFORE `fs::metadata` / `fs::read` (ZERO I/O on `.png`, `.md`, `.lock`, `.json`, etc.).
    // 2. Parallel `rayon` `(mtime_ns, size)` stat gate — ZERO `fs::read` on unchanged tracked files!
    struct PendingRead {
        rel_path: String,
        existing: Option<TrackedFile>,
        size: i64,
        modified_at: i64,
        bytes: Vec<u8>,
    }
    enum StatDiffOutcome {
        Unchanged,
        Added(PendingRead),
        Modified(PendingRead),
    }

    let supported_walk_files: Vec<&str> = walk
        .files
        .iter()
        .map(String::as_str)
        .filter(|p| is_supported_path_with_toml(p, toml_mode))
        .collect();

    let stat_outcomes: Vec<StatDiffOutcome> = supported_walk_files
        .par_iter()
        .map(|&rel_path| {
            let abs = canonical_root.join(rel_path);
            let Ok(meta) = fs::metadata(&abs) else {
                return StatDiffOutcome::Unchanged;
            };
            if !meta.is_file() {
                return StatDiffOutcome::Unchanged;
            }
            let mtime_ns = metadata_mtime_ns(&meta);
            let file_size = i64::try_from(meta.len()).unwrap_or(i64::MAX);

            match tracked_by_path.get(rel_path) {
                None => {
                    if let Ok(bytes) = fs::read(&abs) {
                        StatDiffOutcome::Added(PendingRead {
                            rel_path: rel_path.to_owned(),
                            existing: None,
                            size: i64::try_from(bytes.len()).unwrap_or(i64::MAX),
                            modified_at: mtime_ns,
                            bytes,
                        })
                    } else {
                        StatDiffOutcome::Unchanged
                    }
                }
                Some(tf) => {
                    if mtime_ns == tf.modified_at && file_size == tf.size {
                        return StatDiffOutcome::Unchanged;
                    }
                    if let Ok(bytes) = fs::read(&abs) {
                        let hash = blake3::hash(&bytes);
                        if hash.as_bytes().as_slice() != tf.content_hash.as_slice() {
                            return StatDiffOutcome::Modified(PendingRead {
                                rel_path: rel_path.to_owned(),
                                existing: Some(tf.clone()),
                                size: i64::try_from(bytes.len()).unwrap_or(i64::MAX),
                                modified_at: mtime_ns,
                                bytes,
                            });
                        }
                    }
                    StatDiffOutcome::Unchanged
                }
            }
        })
        .collect();

    let mut pending_added: Vec<PendingRead> = Vec::new();
    let mut pending_modified: Vec<PendingRead> = Vec::new();
    for outcome in stat_outcomes {
        match outcome {
            StatDiffOutcome::Unchanged => {}
            StatDiffOutcome::Added(p) => pending_added.push(p),
            StatDiffOutcome::Modified(p) => pending_modified.push(p),
        }
    }

    // Config/manifest/alias/pack edits (`tsconfig.json`, `jsconfig.json`, `package.json`,
    // `Cargo.toml`, `pyproject.toml`, `.panograph/frameworks/*.toml`) can change module aliases,
    // package labels, or active framework packs even when zero indexed source files changed.
    let nested_repo_prefixes: Vec<String> = walk
        .nested_repos
        .iter()
        .map(|r| r.prefix.clone())
        .collect();
    let (packages, ws_cfg_fp) = compute_workspace_config_fingerprint_with_repos(
        &canonical_root,
        &walk.files,
        &opts.extra_deps,
        &walk.nested_repos,
        Some(&ignore_stack),
    )?;
    if db.get_metadata(META_WORKSPACE_CONFIG)?.as_deref() != Some(ws_cfg_fp.as_str())
        || db.get_metadata(META_TOML_INDEX_MODE)?.as_deref() != Some(config.index.toml.as_str())
    {
        drop(db);
        drop(lock);
        return full_index();
    }

    // Fast `<1 ms` no-op path!
    if deleted_files.is_empty()
        && pending_added.is_empty()
        && pending_modified.is_empty()
        && !opts.force_compact
    {
        if ignore_fp_changed {
            db.set_metadata("ignore_fingerprint", &new_ignore_fp_hex)?;
            db.set_metadata("ignore_excluded_count", &walk.excluded_count.to_string())?;
        }
        return Ok(SyncReport {
            mode: SyncMode::NoOp,
            epoch: manifest.epoch,
            delta_seq: manifest.delta_seq,
            added_files: 0,
            modified_files: 0,
            deleted_files: 0,
            early_cutoff_files: 0,
            re_resolved_files: 0,
            ignore_fingerprint_changed: ignore_fp_changed,
            delta_bytes: 0,
            gc_removed_count: 0,
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        });
    }

    // A manifest edit can allow or forbid edges between any two files of the packages.
    let links_fp = PackageLinks::load(&canonical_root, &packages).fingerprint();
    if db.get_metadata(META_PACKAGE_LINKS)?.as_deref() != Some(links_fp.as_str()) {
        drop(db);
        drop(lock);
        return full_index();
    }

    // Extract added + modified files (fast inline path for 1 file without cloning bytes;
    // rayon parallel batch for >1 files).
    let queries = project_queries_with_repos(&canonical_root, &nested_repo_prefixes)?;
    let total_pending = pending_added.len() + pending_modified.len();
    let split_idx = pending_added.len();
    let batch_extracted: Vec<std::result::Result<ExtractedFile, ExtractError>> =
        if total_pending == 1 {
            let item = pending_added
                .first()
                .or_else(|| pending_modified.first())
                .expect("total_pending == 1");
            vec![extract_file_with_queries(&item.rel_path, &item.bytes, &queries)]
        } else {
            let mut batch_items: Vec<(String, Vec<u8>)> = Vec::with_capacity(total_pending);
            for item in &pending_added {
                batch_items.push((item.rel_path.clone(), item.bytes.clone()));
            }
            for item in &pending_modified {
                batch_items.push((item.rel_path.clone(), item.bytes.clone()));
            }
            extract_batch_parallel_with_queries(&batch_items, &queries)
        };

    struct ChangedFileData {
        file_id: FileId,
        pkg_id: PackageId,
        size: i64,
        modified_at: i64,
        source_bytes: Vec<u8>,
        extracted: ExtractedFile,
        interface_hash: FileInterfaceHash,
    }

    let mut added_extracted: Vec<ChangedFileData> = Vec::new();
    let mut modified_extracted: Vec<ChangedFileData> = Vec::new();

    for (idx, (item, res)) in pending_added
        .into_iter()
        .chain(pending_modified)
        .zip(batch_extracted)
        .enumerate()
    {
        let is_added = idx < split_idx;
        match res {
            Ok(extracted) => {
                let fid = match &item.existing {
                    Some(tf) => tf.file_id,
                    None => {
                        let f = deterministic_file_id(&extracted.rel_path, &occupied_fids);
                        occupied_fids.insert(f.raw());
                        f
                    }
                };
                let pkg_id = assign_package_id(&packages, &extracted.rel_path);
                let iface_hash = compute_interface_hash(&extracted);
                let rec = ChangedFileData {
                    file_id: fid,
                    pkg_id,
                    size: item.size,
                    modified_at: item.modified_at,
                    source_bytes: item.bytes,
                    extracted,
                    interface_hash: iface_hash,
                };
                if is_added {
                    added_extracted.push(rec);
                } else {
                    modified_extracted.push(rec);
                }
            }
            Err(_) => {
                // If a previously tracked file became binary/unparseable, tombstone it cleanly.
                if let Some(tf) = item.existing {
                    deleted_files.push(tf);
                }
            }
        }
    }

    // If all "added" files were unsupported non-code files (e.g. `.txt`/`.png`) and nothing else changed:
    if deleted_files.is_empty()
        && added_extracted.is_empty()
        && modified_extracted.is_empty()
        && !opts.force_compact
    {
        if ignore_fp_changed {
            db.set_metadata("ignore_fingerprint", &new_ignore_fp_hex)?;
            db.set_metadata("ignore_excluded_count", &walk.excluded_count.to_string())?;
        }
        return Ok(SyncReport {
            mode: SyncMode::NoOp,
            epoch: manifest.epoch,
            delta_seq: manifest.delta_seq,
            added_files: 0,
            modified_files: 0,
            deleted_files: 0,
            early_cutoff_files: 0,
            re_resolved_files: 0,
            ignore_fingerprint_changed: ignore_fp_changed,
            delta_bytes: 0,
            gc_removed_count: 0,
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        });
    }

    // Load persisted interface hashes and compute Salsa early-cutoff dirty plan!
    // Fast path: when only existing files were modified, probe ONLY their keys inside
    // `META_INTERFACE_HASHES` (zero 1,200-entry JSON parse/reserialize on Salsa early cutoff!).
    let deleted_fids: Vec<FileId> = deleted_files.iter().map(|t| t.file_id).collect();
    let mod_fids: Vec<FileId> = modified_extracted.iter().map(|f| f.file_id).collect();
    let mut interface_hashes = if added_extracted.is_empty() && deleted_files.is_empty() {
        load_interface_hashes_subset(&db, &mod_fids)?
    } else {
        load_interface_hashes(&db)?
    };

    let added_refs: Vec<(FileId, &ExtractedFile, FileInterfaceHash)> = added_extracted
        .iter()
        .map(|f| (f.file_id, &f.extracted, f.interface_hash))
        .collect();
    let mod_refs: Vec<(FileId, &ExtractedFile, FileInterfaceHash)> = modified_extracted
        .iter()
        .map(|f| (f.file_id, &f.extracted, f.interface_hash))
        .collect();

    let deleted_set: HashSet<FileId> = deleted_fids.iter().copied().collect();
    let workspace = WorkspaceFiles {
        repo_root: &canonical_root,
        packages: &packages,
        files: tracked_by_path
            .values()
            .filter(|t| !deleted_set.contains(&t.file_id))
            .map(|t| (t.file_id, (t.path.as_str(), t.pkg_id, t.language)))
            .chain(added_extracted.iter().chain(&modified_extracted).map(|f| {
                let lang = language_to_u8(&f.extracted.language);
                (f.file_id, (f.extracted.rel_path.as_str(), f.pkg_id, lang))
            }))
            .collect(),
    };
    let changed_facts: Vec<FileFacts> = added_extracted
        .iter()
        .chain(&modified_extracted)
        .map(|f| facts_with_id(&f.extracted, f.file_id))
        .collect();
    // The first or the last import of a framework turns its rules on or off for every file.
    if framework_packs_changed(
        &db,
        &canonical_root,
        &packages,
        &changed_facts,
        &deleted_fids,
        &opts.extra_deps,
        &active_packs,
    )? {
        drop(db);
        drop(lock);
        return full_index();
    }

    let mut dirty_plan = compute_dirty_plan(
        &db,
        &workspace,
        &added_refs,
        &mod_refs,
        &deleted_fids,
        &interface_hashes,
    )?;

    let mut reader = FileReader::new(&canonical_root, &queries, &workspace.files);
    let moved_paths: Vec<&str> = added_extracted
        .iter()
        .map(|f| f.extracted.rel_path.as_str())
        .chain(deleted_files.iter().map(|f| f.path.as_str()))
        .collect();
    let changed_sources: Vec<ChangedSource<'_>> = added_extracted
        .iter()
        .chain(&modified_extracted)
        .map(|f| ChangedSource {
            file: f.file_id,
            extracted: &f.extracted,
            source: &f.source_bytes,
        })
        .collect();

    // Fixpoint between route planning and synthesizer planning: if `keys::plan` wakes an
    // untouched route-defining file (e.g. shared handler `list`), `plan_routes` must re-run with
    // that file in `re_resolve` so its mounting parent file (`server.js`) is loaded into context.
    let mut route_plan = RoutePlan::default();
    let mut synth_plan = keys::SynthPlan::default();
    let mut route_dirty_all: BTreeSet<FileId> = BTreeSet::new();
    for _ in 0..4 {
        let prev_len = dirty_plan.re_resolve_files.len();
        route_plan = plan_routes(
            &db,
            route_keys::Change {
                files: &workspace.files,
                changed: changed_facts.clone(),
                deleted: &deleted_fids,
                moved_paths: moved_paths.clone(),
                re_resolve: &dirty_plan.re_resolve_files,
            },
            &mut reader,
            &packages,
            &opts.extra_deps,
            &active_packs,
        )?;
        route_dirty_all.extend(&route_plan.dirty);
        dirty_plan.re_resolve_files.extend(&route_plan.dirty);

        let body_only_set: BTreeSet<FileId> = dirty_plan
            .early_cutoff_files
            .union(&route_dirty_all)
            .copied()
            .collect();
        synth_plan = keys::plan(
            &db,
            &workspace,
            &changed_sources,
            &deleted_fids,
            &dirty_plan.re_resolve_files,
            // The symbols of these files are what they were.
            &body_only_set,
        )?;
        dirty_plan.re_resolve_files.extend(&synth_plan.dirty);

        if dirty_plan.re_resolve_files.len() == prev_len {
            break;
        }
    }

    // If any modified file's interface actually changed on the subset fast path, load the full
    // interface hash map so we can persist the updated map cleanly.
    if added_extracted.is_empty()
        && deleted_files.is_empty()
        && !dirty_plan.interface_changed_files.is_empty()
    {
        interface_hashes = load_interface_hashes(&db)?;
    }

    // Track cumulative touched files since base epoch for exact DBSP delta algebra.
    let mut touched_since_base = load_delta_touched_files(&db)?;
    for &fid in &dirty_plan.re_resolve_files {
        touched_since_base.insert(fid);
    }
    for &fid in &dirty_plan.deleted_files {
        touched_since_base.insert(fid);
    }

    let step_dirty_count = added_extracted.len() + modified_extracted.len() + deleted_files.len();
    let should_compact_early = opts.force_compact
        || step_dirty_count > MAX_INCREMENTAL_DIRTY_FILES
        || touched_since_base.len() > MAX_INCREMENTAL_DIRTY_FILES;

    let snapshots_dir = panograph_dir.join("snapshots");
    let base_graph_path = snapshots_dir.join(manifest.base_graph_filename());
    let interfaces_unchanged = dirty_plan.interface_changed_files.is_empty();
    // Resolve against a slice of the mmap snapshot instead of loading every node from SQLite:
    // always for body-only edits, and for small add/modify sets with their direct dependents.
    let can_use_snapshot_slice = !should_compact_early
        && base_graph_path.exists()
        && deleted_files.is_empty()
        && (interfaces_unchanged || step_dirty_count <= MAX_SCOPED_CHANGED_FILES);

    let re_extracted_fids: HashSet<FileId> = added_extracted
        .iter()
        .chain(modified_extracted.iter())
        .map(|f| f.file_id)
        .collect();
    let removed_or_reextracted: HashSet<FileId> = re_extracted_fids
        .iter()
        .chain(deleted_fids.iter())
        .copied()
        .collect();

    let mut changed_meta_by_fid: HashMap<FileId, &ChangedFileData> = HashMap::new();
    let mut alloc_inputs: Vec<AllocInput<'_>> = Vec::new();
    for f in added_extracted.iter().chain(modified_extracted.iter()) {
        changed_meta_by_fid.insert(f.file_id, f);
        alloc_inputs.push(AllocInput {
            file_id: f.file_id,
            pkg_id: f.pkg_id,
            extracted: &f.extracted,
            source: &f.source_bytes,
        });
    }

    let re_resolve_set: HashSet<FileId> = dirty_plan.re_resolve_files.iter().copied().collect();

    // Unchanged files that must be resolved again (importers, callers, contract peers), and the
    // ones that only lend their facts to the synthesizers and to the contract engine.
    let context: HashSet<FileId> = synth_plan
        .context
        .union(&route_plan.context)
        .copied()
        .filter(|f| !re_resolve_set.contains(f) && !removed_or_reextracted.contains(f))
        .collect();
    let dependents = read_dependent_files(
        &mut reader,
        tracked_by_path.values().filter_map(|t| {
            let context_only = context.contains(&t.file_id);
            ((context_only || re_resolve_set.contains(&t.file_id))
                && !removed_or_reextracted.contains(&t.file_id))
            .then_some((t.file_id, context_only))
        }),
        &synth_plan.anchors,
    );

    // Open `base_snap` up front when taking the O(dirty) path so we resolve against mmap
    // `graph.cg` (zero full-repo SQLite scan!) AND reuse it for `delta.cg`.
    let mut opened_base_snap: Option<CgSnapshot> = None;

    let (allocator, changed_resolved_by_fid, resolution) = if can_use_snapshot_slice {
        let base_snap = CgSnapshot::open_fast(&base_graph_path)?;
        let prior_delta = if manifest.delta_seq > 0 {
            let prior_path =
                snapshots_dir.join(format!("delta.{}.{}.cg", manifest.epoch, manifest.delta_seq));
            if prior_path.exists() {
                DeltaGraph::open(&prior_path).ok()
            } else {
                None
            }
        } else {
            None
        };

        // O(dirty) allocator seeding: probes mmap `base_snap` + `prior_delta` ONLY for candidate
        // IDs of the edited file(s) + `nid_collisions` (zero full `nodes` scan!).
        let (seed_occupied, existing_collisions) = load_allocator_state_fast(
            &db,
            &base_snap,
            prior_delta.as_ref(),
            &alloc_inputs,
            &removed_or_reextracted,
        )?;
        let mut allocator =
            NodeIdAllocator::with_state(IdNamespace::Base, seed_occupied, existing_collisions);
        let changed_resolved = allocate_files_symbols(&mut allocator, &alloc_inputs, &synth_plan.anchors);
        let changed_resolved_by_fid: HashMap<FileId, ResolvedFileInput> = changed_resolved
            .into_iter()
            .map(|r| (r.file_id, r))
            .collect();

        let tracked_meta: HashMap<FileId, (&str, PackageId, u8)> = tracked_by_path
            .values()
            .map(|tf| (tf.file_id, (tf.path.as_str(), tf.pkg_id, tf.language)))
            .collect();
        let mut dirty_slice: Vec<ResolvedFileInput> =
            changed_resolved_by_fid.values().cloned().collect();
        dirty_slice.extend(load_dependent_files(&db, &dependents)?);
        dirty_slice.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let sliced_out: HashSet<FileId> = removed_or_reextracted
            .iter()
            .chain(dependents.keys())
            .copied()
            .collect();

        let (mut slice_inputs, targeted_contracts, stored_nodes) = load_snapshot_slice_for_dirty_files(
            &canonical_root,
            &db,
            &base_snap,
            prior_delta.as_ref(),
            &packages,
            &tracked_meta,
            &dirty_slice,
            &sliced_out,
            &context,
            &opts.extra_deps,
            &active_packs,
        )?;
        slice_inputs.extend(dirty_slice);
        slice_inputs.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        let resolution = resolve_workspace_with_allocator(
            &canonical_root,
            &packages,
            &slice_inputs,
            &opts.extra_deps,
            &ResolveScope {
                target_files: Some(&re_resolve_set),
                preserved_contracts: Some(&targeted_contracts),
                stored_nodes: Some(&stored_nodes),
                oversized_keys: Some(&synth_plan.oversized),
                active_packs: &active_packs,
                namesakes: &route_plan.namesakes,
                repo_prefixes: &nested_repo_prefixes,
            },
            &mut allocator,
        )?;

        opened_base_snap = Some(base_snap);
        (allocator, changed_resolved_by_fid, resolution)
    } else {
        // Full-workspace path (files deleted, a large change set, or compaction).
        let (untouched_occupied, existing_collisions) =
            load_allocator_state_excluding(&db, &removed_or_reextracted, &dependents)?;
        let mut allocator =
            NodeIdAllocator::with_state(IdNamespace::Base, untouched_occupied, existing_collisions);

        let changed_resolved = allocate_files_symbols(&mut allocator, &alloc_inputs, &synth_plan.anchors);
        let changed_resolved_by_fid: HashMap<FileId, ResolvedFileInput> = changed_resolved
            .into_iter()
            .map(|r| (r.file_id, r))
            .collect();

        let mut all_resolved_inputs: Vec<ResolvedFileInput> =
            load_untouched_files_from_db(&db, &removed_or_reextracted, &dependents)?;
        for resolved in changed_resolved_by_fid.values() {
            all_resolved_inputs.push(resolved.clone());
        }
        all_resolved_inputs.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        let exclude_contracts: HashSet<FileId> = re_resolve_set
            .iter()
            .chain(deleted_fids.iter())
            .copied()
            .collect();
        let (preserved_contracts, stored_nodes) =
            load_preserved_contracts_from_db(&db, &exclude_contracts)?;

        let resolution = resolve_workspace_with_allocator(
            &canonical_root,
            &packages,
            &all_resolved_inputs,
            &opts.extra_deps,
            &ResolveScope {
                target_files: Some(&re_resolve_set),
                preserved_contracts: Some(&preserved_contracts),
                stored_nodes: Some(&stored_nodes),
                oversized_keys: Some(&synth_plan.oversized),
                active_packs: &active_packs,
                namesakes: &route_plan.namesakes,
                repo_prefixes: &nested_repo_prefixes,
            },
            &mut allocator,
        )?;
        (allocator, changed_resolved_by_fid, resolution)
    };

    // Update persisted interface hash map only when interfaces changed or files were added/deleted.
    let iface_json_to_persist = if interfaces_unchanged {
        None
    } else {
        for &fid in &deleted_fids {
            interface_hashes.remove(&fid);
        }
        for f in added_extracted.iter().chain(modified_extracted.iter()) {
            interface_hashes.insert(f.file_id, f.interface_hash);
        }
        let iface_json_map: BTreeMap<u32, String> = interface_hashes
            .iter()
            .map(|(fid, h)| (fid.raw(), hex_encode(h)))
            .collect();
        Some(serde_json::to_string(&iface_json_map)?)
    };

    let now_secs = unix_timestamp_secs();
    let commit_oid_str = discovery
        .head_oid
        .clone()
        .unwrap_or_else(|| manifest.base_commit_oid.clone());

    // Commit ALL incremental updates transactionally to `panograph.db`!
    {
        let tx = DbTxGuard::begin(&db)?;

        // Upsert current package table only when packages may have changed.
        if !interfaces_unchanged {
            for pkg in &packages {
                db.upsert_package(&PackageRecord {
                    pkg_id: pkg.id,
                    name: pkg.name.clone(),
                    root_path: pkg.root_path.clone(),
                    ecosystem: pkg.ecosystem.as_str().to_owned(),
                    manifest_rel: pkg.manifest_rel.clone(),
                    flags: 0,
                })?;
            }
        }

        // 1. Delete removed / newly-ignored files (cascades nodes, edges, contracts, unresolved).
        for tf in &deleted_files {
            db.delete_file_content_fts_by_id(tf.file_id)?;
            let mut dstmt = db
                .conn()
                .prepare_cached("DELETE FROM files WHERE file_id = ?1")?;
            dstmt.execute(params![i64::from(tf.file_id.raw())])?;
            keys::forget(&db, tf.file_id)?;
            route_keys::forget(&db, tf.file_id)?;
        }

        // 2. Update added & modified files and upsert their nodes WITHOUT deleting surviving
        //    `NodeId`s (preserves incoming edges from untouched callers on Salsa early cutoff!).
        let mut synth_by_fid: HashMap<FileId, Vec<&AllocatedSymbol>> = HashMap::new();
        for sym in &resolution.synthesized_nodes {
            synth_by_fid.entry(sym.file_id).or_default().push(sym);
        }
        for (fid, resolved) in &changed_resolved_by_fid {
            let meta = changed_meta_by_fid[fid];
            let extra_nodes = synth_by_fid.get(fid).map_or(&[][..], Vec::as_slice);
            let total_file_nodes = resolved.nodes.len().saturating_add(extra_nodes.len());
            db.upsert_file(&FileRecord {
                file_id: meta.file_id,
                path: meta.extracted.rel_path.clone(),
                pkg_id: meta.pkg_id,
                content_hash: meta.extracted.content_hash.to_vec(),
                git_blob_oid: None,
                language: resolved.lang_code,
                size: meta.size,
                modified_at: meta.modified_at,
                indexed_at: now_secs,
                node_count: u32::try_from(total_file_nodes).unwrap_or(u32::MAX),
                flags: 0,
                errors: if meta.extracted.warnings.is_empty() {
                    None
                } else {
                    Some(meta.extracted.warnings.join("\n"))
                },
                scip_doc_hash: None,
            })?;

            let new_nids: HashSet<u32> = resolved
                .nodes
                .iter()
                .map(|n| n.nid.raw())
                .chain(extra_nodes.iter().map(|n| n.nid.raw()))
                .collect();
            let mut old_nids = Vec::new();
            {
                let mut stmt = db
                    .conn()
                    .prepare_cached("SELECT nid FROM nodes WHERE file_id = ?1")?;
                let rows = stmt.query_map(params![i64::from(fid.raw())], |r| r.get::<_, u32>(0))?;
                for row in rows {
                    old_nids.push(row?);
                }
            }
            if old_nids.iter().any(|n| !new_nids.contains(n)) {
                let mut dstmt = db
                    .conn()
                    .prepare_cached("DELETE FROM nodes WHERE nid = ?1")?;
                for old_nid in old_nids {
                    if !new_nids.contains(&old_nid) {
                        dstmt.execute(params![i64::from(old_nid)])?;
                    }
                }
            }

            for sym in &resolved.nodes {
                db.upsert_node(&symbol_to_node_row(sym))?;
            }
            for sym in extra_nodes {
                db.upsert_node(&symbol_to_node_row(sym))?;
            }

            db.delete_file_content_fts_by_id(*fid)?;
            insert_file_fts_and_bm25_stats(
                &db,
                *fid,
                &resolved.rel_path,
                resolved.is_test_file,
                &resolved.file_facts,
                resolved
                    .nodes
                    .iter()
                    .chain(extra_nodes.iter().copied())
                    .map(|n| (n.kind, n.name.as_str(), n.signature.as_deref(), n.docstring.as_deref())),
                &meta.source_bytes,
            )?;
            let surface_blob = encode_surface(&PersistedFileSurface::from_resolved(resolved))?;
            db.upsert_file_surface(*fid, &surface_blob)?;
        }
        // Upsert any synthesized route nodes for untouched 1-hop re-resolved dependents.
        for (&fid, extra_nodes) in &synth_by_fid {
            if changed_resolved_by_fid.contains_key(&fid) {
                continue;
            }
            for sym in extra_nodes {
                db.upsert_node(&symbol_to_node_row(sym))?;
            }
        }

        // The routes of an unchanged file follow a prefix that is stated in another file.
        for (fid, dep) in dependents.iter().filter(|(fid, _)| re_resolve_set.contains(fid)) {
            let new_routes = synth_by_fid.get(fid).map_or(&[][..], Vec::as_slice);
            if replace_synthesized_routes(&db, *fid, &dep.extracted, new_routes)? {
                db.delete_file_content_fts_by_id(*fid)?;
                let node_meta = node_bm25_rows(&db, *fid)?;
                let is_test = is_test_rel_path(&dep.extracted.rel_path)
                    || dep.extracted.nodes.iter().any(|n| n.is_test);
                insert_file_fts_and_bm25_stats(
                    &db,
                    *fid,
                    &dep.extracted.rel_path,
                    is_test,
                    &dep.extracted.file_facts,
                    node_meta
                        .iter()
                        .map(|(k, name, sig, doc)| (*k, name.as_str(), sig.as_deref(), doc.as_deref())),
                    &dep.source,
                )?;
            }
        }

        // Persist updated collisions.
        if !allocator.collisions().is_empty() {
            let mut cstmt = db.conn().prepare_cached(
                "INSERT OR REPLACE INTO nid_collisions (raw_hash128, nid) VALUES (?1, ?2)",
            )?;
            for (&raw_hash, &nid) in allocator.collisions() {
                cstmt.execute(params![raw_hash.as_slice(), i64::from(nid.raw())])?;
            }
        }

        // 3. Replace outgoing edges, contracts, and unresolved_refs ONLY for `re_resolve_set`.
        {
            let mut del_edges = db.conn().prepare_cached(
                "DELETE FROM edges WHERE src IN (SELECT nid FROM nodes WHERE file_id = ?1)",
            )?;
            let mut del_contracts = db
                .conn()
                .prepare_cached("DELETE FROM contracts WHERE file_id = ?1")?;
            let mut del_unres = db
                .conn()
                .prepare_cached("DELETE FROM unresolved_refs WHERE file_id = ?1")?;
            for &fid in &re_resolve_set {
                let fid_i64 = i64::from(fid.raw());
                del_edges.execute(params![fid_i64])?;
                del_contracts.execute(params![fid_i64])?;
                del_unres.execute(params![fid_i64])?;
            }
        }

        // Defense-in-depth for cross-tier / synthesized edges whose `src` belongs to an untouched
        // file outside `re_resolve_set`: replace stale cross-tier edges at that callsite and mark
        // `src`'s file touched so `build_cumulative_delta` includes the updated outgoing edge.
        {
            let mut src_file_stmt = db
                .conn()
                .prepare_cached("SELECT file_id FROM nodes WHERE nid = ?1")?;
            let mut del_stale_ct = db.conn().prepare_cached(
                "DELETE FROM edges WHERE src = ?1 AND kind = ?2 AND callsite_line = ?3 AND (flags & ?4) != 0",
            )?;
            let mut src_fid_cache: HashMap<NodeId, Option<FileId>> = HashMap::new();
            let mut cleared_ct: HashSet<(NodeId, u8, u32)> = HashSet::new();
            for edge in &resolution.edges {
                let src_fid = *src_fid_cache.entry(edge.src).or_insert_with(|| {
                    src_file_stmt
                        .query_row(params![i64::from(edge.src.raw())], |r| r.get::<_, u32>(0))
                        .ok()
                        .map(FileId)
                });
                if let Some(sfid) = src_fid
                    && !re_resolve_set.contains(&sfid)
                {
                    if edge.flags.contains(EdgeFlags::CROSS_TIER)
                        && cleared_ct.insert((edge.src, edge.kind as u8, edge.callsite_line))
                    {
                        del_stale_ct.execute(params![
                            i64::from(edge.src.raw()),
                            i64::from(edge.kind as u8),
                            i64::from(edge.callsite_line),
                            i64::from(EdgeFlags::CROSS_TIER.bits()),
                        ])?;
                    }
                    touched_since_base.insert(sfid);
                }
            }
        }

        persist_resolution_outputs(&db, &resolution)?;
        for (&fid, dep_hashes) in &resolution.file_deps {
            db.replace_file_deps(fid, dep_hashes)?;
        }
        keys::persist(
            &db,
            changed_resolved_by_fid
                .values()
                .map(|f| (f.file_id, f.source.synth.as_slice()))
                .chain(dependents.iter().map(|(&fid, d)| (fid, d.facts.synth.as_slice()))),
        )?;
        route_keys::persist(&db, &route_plan.rows)?;

        if ignore_fp_changed {
            db.set_metadata("ignore_fingerprint", &new_ignore_fp_hex)?;
            db.set_metadata("ignore_excluded_count", &walk.excluded_count.to_string())?;
        }
        if commit_oid_str != manifest.base_commit_oid {
            db.set_metadata("base_commit_oid", &commit_oid_str)?;
        }
        if let Some(iface_json) = iface_json_to_persist.as_deref() {
            db.set_metadata(META_INTERFACE_HASHES, iface_json)?;
        }
        if !should_compact_early && base_graph_path.exists() {
            let touched_vec: Vec<u32> = touched_since_base.iter().map(|f| f.raw()).collect();
            db.set_metadata(
                META_DELTA_TOUCHED_FILES,
                &serde_json::to_string(&touched_vec)?,
            )?;
        }

        tx.commit()?;
    }

    // Release transient Pass 1–5 extraction/resolution structures BEFORE delta or full snapshot
    // compilation so peak RSS does not hold both Pass 1–5 arenas and CSR builders (W1.4).
    let added_files_count = added_extracted.len();
    let modified_files_count = modified_extracted.len();
    let deleted_files_count = deleted_files.len();
    let early_cutoff_files_count = dirty_plan.early_cutoff_files.len();
    let re_resolved_files_count = dirty_plan.re_resolve_files.len();
    drop(changed_meta_by_fid);
    drop(changed_resolved_by_fid);
    drop(added_extracted);
    drop(modified_extracted);
    drop(deleted_files);
    drop(dependents);
    drop(resolution);
    drop(route_plan);
    drop(dirty_plan);
    drop(allocator);
    drop(walk);
    drop(packages);
    drop(interface_hashes);
    drop(iface_json_to_persist);

    fs::create_dir_all(&snapshots_dir)?;

    // Try incremental `delta.cg` unless compaction threshold was exceeded or base is missing.
    if !should_compact_early && base_graph_path.exists() {
        let base_snap = match opened_base_snap {
            Some(snap) => snap,
            None => CgSnapshot::open_fast(&base_graph_path)?,
        };
        let next_delta_seq = manifest.delta_seq.saturating_add(1);
        let (delta, _plan) =
            build_cumulative_delta(&base_snap, &db, &touched_since_base, next_delta_seq)?;
        let delta_bytes = delta.to_bytes()?;

        if delta_bytes.len() <= MAX_DELTA_BYTES {
            let delta_filename = format!("delta.{}.{}.cg", manifest.epoch, next_delta_seq);
            let delta_path = snapshots_dir.join(&delta_filename);
            DeltaGraph::write_serialized_atomic(&delta_bytes, &delta_path)?;

            let new_manifest = CurrentManifest {
                version_envelope: current_env,
                repo_fingerprint: manifest.repo_fingerprint.clone(),
                base_commit_oid: commit_oid_str,
                epoch: manifest.epoch,
                nonce: manifest.nonce,
                delta_seq: next_delta_seq,
                db_wal_gen: manifest.db_wal_gen.saturating_add(1),
            };
            new_manifest.write_atomic(&manifest_path)?;

            return Ok(SyncReport {
                mode: SyncMode::IncrementalDelta,
                epoch: new_manifest.epoch,
                delta_seq: next_delta_seq,
                added_files: added_files_count,
                modified_files: modified_files_count,
                deleted_files: deleted_files_count,
                early_cutoff_files: early_cutoff_files_count,
                re_resolved_files: re_resolved_files_count,
                ignore_fingerprint_changed: ignore_fp_changed,
                delta_bytes: delta_bytes.len(),
                gc_removed_count: 0,
                elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            });
        }
    }

    // Compaction path: compile immutable `graph.<epoch+1>.cg`, flip manifest, GC `< epoch - 1`.
    let new_epoch = manifest.epoch.saturating_add(1);
    let new_nonce = derive_snapshot_nonce(new_epoch, &discovery.repo_fingerprint, &new_ignore_fp);
    let commit_oid_20 = parse_commit_oid_20(&commit_oid_str);
    let snap_input = db.export_snapshot_input(
        new_epoch,
        new_nonce,
        discovery.repo_fingerprint,
        commit_oid_20,
    )?;
    let new_graph_path = snapshots_dir.join(format!("graph.{new_epoch}.cg"));
    let _header = CgSnapshotBuilder::write_atomic(&snap_input, &new_graph_path)?;
    let _verified = CgSnapshot::open(&new_graph_path)?;

    db.set_metadata(META_DELTA_TOUCHED_FILES, "[]")?;

    let new_manifest = CurrentManifest {
        version_envelope: current_env,
        repo_fingerprint: manifest.repo_fingerprint.clone(),
        base_commit_oid: commit_oid_str,
        epoch: new_epoch,
        nonce: new_nonce,
        delta_seq: 0,
        db_wal_gen: manifest.db_wal_gen.saturating_add(1),
    };
    new_manifest.write_atomic(&manifest_path)?;

    let gc_removed = gc_old_snapshots(&panograph_dir, new_epoch)?;

    Ok(SyncReport {
        mode: SyncMode::Compacted,
        epoch: new_epoch,
        delta_seq: 0,
        added_files: added_files_count,
        modified_files: modified_files_count,
        deleted_files: deleted_files_count,
        early_cutoff_files: early_cutoff_files_count,
        re_resolved_files: re_resolved_files_count,
        ignore_fingerprint_changed: ignore_fp_changed,
        delta_bytes: 0,
        gc_removed_count: gc_removed.len(),
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

/// Synchronize a linked git worktree against the main checkout's immutable snapshot:
/// - Hardlinks main's `graph.<epoch>.cg` into `<wt>/.panograph/base/graph.<epoch>.cg` (never
///   mutates `main_root`).
/// - Extracts and resolves ONLY files changed or added relative to main using
///   [`NodeIdAllocator::new_overlay()`] (Bit-31 `NodeId` namespace!).
/// - Tombstones base `NodeId`s of modified/deleted files and re-wires live base callers onto
///   matching overlay symbols.
/// - Atomically writes `<wt>/.panograph/overlay.cg` and `<wt>/.panograph/worktree.manifest`.
pub fn sync_worktree_overlay(
    wt_root: &Path,
    main_root: &Path,
    config: &EffectiveConfig,
) -> Result<OverlayReport> {
    sync_worktree_overlay_with_options(wt_root, main_root, config, None)
}

/// Synchronize a linked git worktree overlay with an optional `write.lock` acquisition timeout.
pub fn sync_worktree_overlay_with_options(
    wt_root: &Path,
    main_root: &Path,
    config: &EffectiveConfig,
    lock_timeout: Option<std::time::Duration>,
) -> Result<OverlayReport> {
    sync_worktree_overlay_prefix_with_options(wt_root, main_root, None, config, lock_timeout)
}

/// Synchronize a linked git worktree overlay against either a main checkout's `.panograph/`
/// (`base_prefix = None`) or an enclosing umbrella polyrepo's `.panograph/` (`base_prefix =
/// Some("<child_prefix>")`), mapping `<wt_rel>` <-> `<prefix>/<wt_rel>` via [`DualRootMapper`].
pub fn sync_worktree_overlay_prefix_with_options(
    wt_root: &Path,
    main_root: &Path,
    base_prefix: Option<&str>,
    config: &EffectiveConfig,
    lock_timeout: Option<std::time::Duration>,
) -> Result<OverlayReport> {
    let started = Instant::now();
    let canonical_wt = fs::canonicalize(wt_root)?;
    let canonical_main = fs::canonicalize(main_root)?;
    let normalized_prefix: Option<String> = base_prefix
        .map(|p| p.trim_matches('/').to_string())
        .filter(|p| !p.is_empty());
    let mapper = if normalized_prefix.is_some() {
        DualRootMapper::with_overlay(
            canonical_main.clone(),
            normalized_prefix.clone(),
            canonical_wt.clone(),
        )
    } else {
        DualRootMapper::single(canonical_wt.clone())
    };
    let prefix_slash = normalized_prefix.as_ref().map(|p| format!("{p}/"));

    let main_pano = canonical_main.join(".panograph");
    let wt_pano = canonical_wt.join(".panograph");
    ensure_index_dir(&wt_pano)?;

    // Acquire write lock strictly on the worktree directory (main stays 100% read-only!).
    let _wt_lock = match lock_timeout {
        Some(timeout) => WriteLock::acquire_timeout(&wt_pano, timeout)?,
        None => WriteLock::acquire(&wt_pano)?,
    };

    let main_manifest = CurrentManifest::read_from(&main_pano.join(CURRENT_MANIFEST_FILE))?;
    let pinned_base_path = pin_worktree_base(&main_pano, &wt_pano, main_manifest.epoch)?;
    let (pinned_delta_path, expected_delta_rel) = match main_manifest.delta_graph_filename() {
        Some(delta_name) => {
            let p = pin_worktree_delta(&main_pano, &wt_pano, &delta_name)?;
            (Some(p), Some(format!("base/{delta_name}")))
        }
        None => (None, None),
    };

    // Open main's `panograph.db` strictly read-only.
    let main_db = open_db_ro(&main_pano.join("panograph.db"), &RoOpenOptions::default())?;
    let main_nested_repos = load_nested_repos(&main_db);
    let main_repo_prefixes: Vec<String> = main_nested_repos
        .iter()
        .map(|r| r.prefix.clone())
        .collect();

    // Discover worktree checkout and single-pass filtered walk of supported worktree files.
    let wt_discovery = discover_repo(&canonical_wt)?;
    let ignore_opts = IgnoreStackOptions::from_effective_config(config);
    let toml_mode = config.index.toml;
    let (ignore_stack, walk) = IgnoreStack::build_and_walk_filtered(
        &canonical_wt,
        wt_discovery.common_dir(),
        ignore_opts,
        |p| is_supported_path_with_toml(p, toml_mode),
    )?;

    // Read main's tracked file metadata from read-only `main_db`.
    struct MainTracked {
        file_id: FileId,
        pkg_id: PackageId,
        language: u8,
        content_hash: Vec<u8>,
        size: i64,
        modified_at: i64,
    }
    let mut main_files: HashMap<String, MainTracked> = HashMap::new();
    let mut occupied_fids: HashSet<u32> = HashSet::new();
    {
        let mut stmt = main_db.conn().prepare_cached(
            "SELECT file_id, path, pkg_id, language, content_hash, size, modified_at FROM files",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(1)?,
                MainTracked {
                    file_id: FileId(r.get::<_, u32>(0)?),
                    pkg_id: PackageId(r.get::<_, u32>(2)?),
                    language: r.get::<_, u8>(3)?,
                    content_hash: r.get::<_, Vec<u8>>(4)?,
                    size: r.get::<_, i64>(5)?,
                    modified_at: r.get::<_, i64>(6)?,
                },
            ))
        })?;
        for row in rows {
            let (path, info) = row?;
            occupied_fids.insert(info.file_id.raw());
            main_files.insert(path, info);
        }
    }

    // Map every walked worktree-relative path to its canonical umbrella-relative path so
    // deletion checks ONLY sweep `main_files` inside `prefix_slash` (never sibling repos!).
    let walked_umb_paths: Vec<String> = walk
        .files
        .iter()
        .map(|rel| mapper.to_umbrella_rel(rel))
        .collect();
    let walked_set: HashSet<&str> = walked_umb_paths.iter().map(String::as_str).collect();
    let mut wt_deleted_fids: HashSet<FileId> = HashSet::new();
    for (path, info) in &main_files {
        if let Some(ref pfx_slash) = prefix_slash
            && !path.starts_with(pfx_slash.as_str())
        {
            continue;
        }
        if !walked_set.contains(path.as_str()) {
            wt_deleted_fids.insert(info.file_id);
        }
    }

    let (packages, wt_ws_cfg_fp, config_changed) = if let Some(ref pfx) = normalized_prefix {
        let main_packages = load_packages_from_db(&main_db);
        let spliced = splice_packages_for_prefix(&canonical_wt, pfx, &main_packages, &ignore_stack)?;
        let child_fp = child_config_fingerprint(&canonical_wt, &walk.files, pfx, &[], &ignore_stack)?;
        let stored_map = load_repo_config_fps(&main_db);
        let changed = stored_map
            .get(pfx)
            .is_none_or(|prev| prev.as_str() != child_fp.as_str());
        (spliced, child_fp, changed)
    } else {
        let (pkgs, fp) = compute_workspace_config_fingerprint_with_repos(
            &canonical_wt,
            &walk.files,
            &[],
            &walk.nested_repos,
            Some(&ignore_stack),
        )?;
        let changed =
            main_db.get_metadata(META_WORKSPACE_CONFIG)?.as_deref() != Some(fp.as_str());
        (pkgs, fp, changed)
    };

    // Stat every supported file once. The files that match main's record need no more work, and
    // the others decide, without a read, whether anything changed since the last overlay.
    let supported_wt_paths: Vec<(&str, &str)> = walk
        .files
        .iter()
        .zip(walked_umb_paths.iter())
        .filter(|(rel, _)| is_supported_path_with_toml(rel.as_str(), toml_mode))
        .map(|(rel, umb)| (rel.as_str(), umb.as_str()))
        .collect();
    let mut wt_stats: Vec<(&str, i64, i64)> = supported_wt_paths
        .par_iter()
        .filter_map(|&(wt_rel, umb_rel)| {
            let meta = fs::metadata(canonical_wt.join(wt_rel))
                .ok()
                .filter(fs::Metadata::is_file)?;
            let mtime_ns = metadata_mtime_ns(&meta);
            let size = i64::try_from(meta.len()).unwrap_or(i64::MAX);
            let is_mains = main_files
                .get(umb_rel)
                .is_some_and(|info| mtime_ns == info.modified_at && size == info.size);
            (!is_mains).then_some((umb_rel, size, mtime_ns))
        })
        .collect();
    wt_stats.sort_unstable();

    let overlay_path = wt_pano.join("overlay.cg");
    let overlay_db_path = wt_pano.join("overlay.db");
    let meta_path = wt_pano.join(OVERLAY_META_FILE);
    let wt_manifest_path = wt_pano.join(WORKTREE_MANIFEST_FILE);
    let state_path = wt_pano.join(OVERLAY_STATE_FILE);
    let state_hash = {
        let mut deleted: Vec<u32> = wt_deleted_fids.iter().map(|f| f.raw()).collect();
        deleted.sort_unstable();
        compute_worktree_state_hash(
            &main_manifest,
            &wt_discovery.head_oid,
            &hex_encode(&ignore_stack.fingerprint_loaded_sources()),
            &wt_ws_cfg_fp,
            &deleted,
            &wt_stats,
        )?
    };
    if overlay_path.exists()
        && meta_path.exists()
        && let Ok(wt_manifest) = WorktreeManifest::read_from(&wt_manifest_path)
        && (wt_manifest.base_epoch, wt_manifest.base_nonce)
            == (main_manifest.epoch, main_manifest.nonce)
        && wt_manifest.pinned_delta_rel == expected_delta_rel
        && let Some(state) = fs::read(&state_path)
            .ok()
            .and_then(|raw| serde_json::from_slice::<OverlayState>(&raw).ok())
        && state.hash == state_hash
        && state.overlay_seq == wt_manifest.overlay_seq
        && (overlay_db_path.exists()
            || (state.overlay_nodes == 0
                && state.tombstoned_nodes == 0
                && expected_delta_rel.is_none()))
    {
        return Ok(OverlayReport {
            worktree_root: canonical_wt,
            main_root: canonical_main,
            base_epoch: main_manifest.epoch,
            base_nonce: main_manifest.nonce,
            overlay_seq: state.overlay_seq,
            changed_files: 0,
            deleted_files: 0,
            overlay_nodes: state.overlay_nodes,
            overlay_edges: state.overlay_edges,
            tombstoned_nodes: state.tombstoned_nodes,
            pinned_base_path,
            overlay_path,
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        });
    }
    let base_snap = CgSnapshot::open_fast(&pinned_base_path)?;
    let main_delta = match &pinned_delta_path {
        Some(p) => Some(DeltaGraph::open(p)?),
        None => None,
    };

    // Read and hash only the files whose stat differs from main's record.
    enum WtScanOutcome {
        Unchanged,
        Modified(String, FileId, Vec<u8>),
        Added(String, Vec<u8>),
    }
    let scan_outcomes: Vec<WtScanOutcome> = wt_stats
        .par_iter()
        .map(|&(umb_rel, file_size, _)| {
            let Some(abs) = mapper.resolve_disk_path(umb_rel) else {
                return WtScanOutcome::Unchanged;
            };
            match main_files.get(umb_rel) {
                Some(info) => {
                    let Ok(bytes) = fs::read(&abs) else {
                        return WtScanOutcome::Unchanged;
                    };
                    if file_size != info.size
                        || blake3::hash(&bytes).as_bytes().as_slice() != info.content_hash.as_slice()
                    {
                        WtScanOutcome::Modified(umb_rel.to_owned(), info.file_id, bytes)
                    } else {
                        WtScanOutcome::Unchanged
                    }
                }
                None => {
                    let Ok(bytes) = fs::read(&abs) else {
                        return WtScanOutcome::Unchanged;
                    };
                    WtScanOutcome::Added(umb_rel.to_owned(), bytes)
                }
            }
        })
        .collect();

    let mut wt_changed_raw: Vec<(String, FileId, Vec<u8>)> = Vec::new();
    let mut wt_modified_fids: HashSet<FileId> = HashSet::new();
    for outcome in scan_outcomes {
        match outcome {
            WtScanOutcome::Unchanged => {}
            WtScanOutcome::Modified(rel_path, fid, bytes) => {
                wt_modified_fids.insert(fid);
                wt_changed_raw.push((rel_path, fid, bytes));
            }
            WtScanOutcome::Added(rel_path, bytes) => {
                let fid = deterministic_file_id(&rel_path, &occupied_fids);
                occupied_fids.insert(fid.raw());
                wt_changed_raw.push((rel_path, fid, bytes));
            }
        }
    }

    // Extract ONLY changed/added worktree files in parallel!
    let queries = if normalized_prefix.is_some() {
        let mut reg = PackRegistry::with_builtins()?;
        let mut loaded = reg.load_from_repo(&canonical_main)?;
        loaded += reg.load_from_repo(&canonical_wt)?;
        if loaded == 0 {
            Arc::clone(TsQuerySet::builtin())
        } else {
            Arc::new(TsQuerySet::for_project(&reg)?)
        }
    } else {
        project_queries_with_repos(&canonical_wt, &[])?
    };
    let mut wt_extracted: Vec<(FileId, PackageId, ExtractedFile, Vec<u8>)> = wt_changed_raw
        .into_par_iter()
        .filter_map(|(umb_rel, fid, bytes)| {
            let ext = extract_file_with_queries(&umb_rel, &bytes, &queries).ok()?;
            let pkg_id = assign_package_id(&packages, &ext.rel_path);
            Some((fid, pkg_id, ext, bytes))
        })
        .collect();

    let changed_files = wt_extracted.len();

    let main_packs = load_active_packs(&main_db)?;
    let deleted_vec: Vec<FileId> = wt_deleted_fids.iter().copied().collect();
    let changed_facts_check: Vec<FileFacts> = wt_extracted
        .iter()
        .map(|(f, _, ext, _)| facts_with_id(ext, *f))
        .collect();
    let packs_changed = match &main_packs {
        Some(active) => framework_packs_changed(
            &main_db,
            &canonical_wt,
            &packages,
            &changed_facts_check,
            &deleted_vec,
            &[],
            active,
        )?,
        None => true,
    };

    let changed_paths: Vec<(FileId, PackageId, String, u8)> = wt_extracted
        .iter()
        .map(|(fid, pkg, ext, _)| (*fid, *pkg, ext.rel_path.clone(), language_to_u8(&ext.language)))
        .collect();
    let live_files: HashMap<FileId, (&str, PackageId, u8)> = main_files
        .iter()
        .filter(|(_, info)| !wt_deleted_fids.contains(&info.file_id))
        .map(|(path, info)| (info.file_id, (path.as_str(), info.pkg_id, info.language)))
        .chain(changed_paths.iter().map(|(f, pkg, path, lang)| (*f, (path.as_str(), *pkg, *lang))))
        .collect();
    let mut reader = FileReader::with_mapper(&mapper, &queries, &live_files);

    let (route_plan, effective_packs): (RoutePlan, Vec<String>) = if config_changed || packs_changed
    {
        // When `base_prefix` is set, re-extract ONLY the overlaid child repo's files (never the
        // 19 untouched sibling repos!). Cross-repo dependents still resolve via `main_db`.
        let already_in_wt: HashSet<FileId> = wt_extracted.iter().map(|f| f.0).collect();
        let remaining_fids: Vec<FileId> = live_files
            .iter()
            .filter(|(f, (path, _, _))| {
                !already_in_wt.contains(f)
                    && prefix_slash
                        .as_deref()
                        .is_none_or(|pfx_slash| path.starts_with(pfx_slash))
            })
            .map(|(f, _)| *f)
            .collect();
        reader.read(&remaining_fids);
        for fid in remaining_fids {
            if let Some((source, extracted)) = reader.read.remove(&fid) {
                let pkg_id = assign_package_id(&packages, &extracted.rel_path);
                if main_files.contains_key(&extracted.rel_path) {
                    wt_modified_fids.insert(fid);
                }
                wt_extracted.push((fid, pkg_id, extracted, source));
            }
        }
        for (_, pkg_id, ext, _) in &mut wt_extracted {
            *pkg_id = assign_package_id(&packages, &ext.rel_path);
        }
        let mut reg = PackRegistry::with_builtins()?;
        reg.load_from_repo(&canonical_wt)?;
        let mut deps = discover_dependencies(&canonical_wt, &packages, &[], &[]);
        for (_, _, ext, _) in &wt_extracted {
            add_imported_dependencies(
                &mut deps,
                ext.file_facts.imports.iter().map(|i| i.module_path.as_str()),
            );
        }
        let wt_active: Vec<String> = reg
            .active_packs(&deps)
            .into_iter()
            .map(|p| p.id.clone())
            .collect();
        (RoutePlan::default(), wt_active)
    } else {
        // 1. Expand unchanged worktree files whose edges can change because of added, modified, or
        //    deleted files relative to `main` FIRST (matching `sync_project`), so `plan_routes`
        //    below sees every re-resolved file (e.g. a route caller behind a cross-file wrapper)
        //    and loads its wrapper/mount provider files into `route_plan.context`!
        let wt_workspace = WorkspaceFiles {
            repo_root: &canonical_wt,
            packages: &packages,
            files: live_files.clone(),
        };
        let mut wt_added_refs: Vec<(FileId, &ExtractedFile)> = Vec::new();
        let mut wt_modified_refs: Vec<(FileId, &ExtractedFile)> = Vec::new();
        for (fid, _, ext, _) in &wt_extracted {
            if main_files.contains_key(&ext.rel_path) {
                wt_modified_refs.push((*fid, ext));
            } else {
                wt_added_refs.push((*fid, ext));
            }
        }
        let affected = affected_files(
            &main_db,
            &wt_workspace,
            &wt_added_refs,
            &wt_modified_refs,
            &deleted_vec,
        )?;
        let already_in_wt: HashSet<FileId> = wt_extracted.iter().map(|f| f.0).collect();
        let tombstone_seed: HashSet<FileId> =
            wt_modified_fids.union(&wt_deleted_fids).copied().collect();
        let contract_owners = worktree_contract_owner_files(&main_db, &tombstone_seed)?;
        let mut extra_affected: Vec<FileId> = affected
            .into_iter()
            .chain(contract_owners)
            .filter(|f| live_files.contains_key(f) && !already_in_wt.contains(f))
            .collect();
        extra_affected.sort_unstable();
        extra_affected.dedup();
        reader.read(&extra_affected);
        for file in extra_affected {
            if let (Some((source, extracted)), Some(&(_, pkg_id, _))) =
                (reader.read.remove(&file), live_files.get(&file))
            {
                wt_modified_fids.insert(file);
                wt_extracted.push((file, pkg_id, extracted, source));
            }
        }

        // 2. Fixpoint between cross-file route/wrapper planning and synthesizer key planning
        //    so unchanged main files woken by either (`plan.dirty` or `synth.dirty`) are promoted
        //    into `wt_extracted` + `wt_modified_fids` and load their route/synth context cleanly.
        let active_packs = main_packs.clone().unwrap_or_default();
        let run_plan = |extracted: &[(FileId, PackageId, ExtractedFile, Vec<u8>)],
                        reader: &mut FileReader<'_>|
         -> Result<RoutePlan> {
            let re_resolve: BTreeSet<FileId> = extracted.iter().map(|f| f.0).collect();
            let added = changed_paths.iter().map(|(_, _, path, _)| path.as_str());
            plan_routes(
                &main_db,
                route_keys::Change {
                    files: &live_files,
                    changed: extracted.iter().map(|(f, _, ext, _)| facts_with_id(ext, *f)).collect(),
                    deleted: &deleted_vec,
                    moved_paths: added
                        .filter(|path| !main_files.contains_key(*path))
                        .chain(
                            main_files
                                .iter()
                                .filter(|(_, info)| wt_deleted_fids.contains(&info.file_id))
                                .map(|(path, _)| path.as_str()),
                        )
                        .collect(),
                    re_resolve: &re_resolve,
                },
                reader,
                &packages,
                &[],
                &active_packs,
            )
        };
        let mut plan = RoutePlan::default();
        for _ in 0..4 {
            let prev_len = wt_extracted.len();
            plan = run_plan(&wt_extracted, &mut reader)?;
            let mut extra_dirty: Vec<FileId> = {
                let already: HashSet<FileId> = wt_extracted.iter().map(|f| f.0).collect();
                plan.dirty
                    .iter()
                    .copied()
                    .filter(|f| live_files.contains_key(f) && !already.contains(f))
                    .collect()
            };
            let re_resolve_now: BTreeSet<FileId> = wt_extracted
                .iter()
                .map(|f| f.0)
                .chain(extra_dirty.iter().copied())
                .collect();
            let synth_sources: Vec<ChangedSource<'_>> = wt_extracted
                .iter()
                .map(|(fid, _, ext, bytes)| ChangedSource {
                    file: *fid,
                    extracted: ext,
                    source: bytes,
                })
                .collect();
            let synth_check = keys::plan(
                &main_db,
                &wt_workspace,
                &synth_sources,
                &deleted_vec,
                &re_resolve_now,
                &BTreeSet::new(),
            )?;
            {
                let already: HashSet<FileId> = wt_extracted.iter().map(|f| f.0).collect();
                extra_dirty.extend(
                    synth_check
                        .dirty
                        .iter()
                        .copied()
                        .filter(|f| live_files.contains_key(f) && !already.contains(f)),
                );
                let tombstone_now: HashSet<FileId> =
                    wt_modified_fids.union(&wt_deleted_fids).copied().collect();
                for owner_fid in worktree_contract_owner_files(&main_db, &tombstone_now)? {
                    if live_files.contains_key(&owner_fid) && !already.contains(&owner_fid) {
                        extra_dirty.push(owner_fid);
                    }
                }
            }
            extra_dirty.sort_unstable();
            extra_dirty.dedup();
            if !extra_dirty.is_empty() {
                reader.read(&extra_dirty);
                for file in extra_dirty {
                    if let (Some((source, extracted)), Some(&(_, pkg_id, _))) =
                        (reader.read.remove(&file), live_files.get(&file))
                    {
                        wt_modified_fids.insert(file);
                        wt_extracted.push((file, pkg_id, extracted, source));
                    }
                }
            }
            if wt_extracted.len() == prev_len {
                break;
            }
        }
        (plan, active_packs)
    };

    // Allocate Bit-31 overlay `NodeId`s via `NodeIdAllocator::new_overlay()`.
    let mut overlay_alloc = NodeIdAllocator::new_overlay();
    let alloc_slices: Vec<AllocInput<'_>> = wt_extracted
        .iter()
        .map(|(fid, pkg, ext, bytes)| AllocInput {
            file_id: *fid,
            pkg_id: *pkg,
            extracted: ext,
            source: bytes,
        })
        .collect();
    let tombstoned_file_ids: HashSet<FileId> = wt_deleted_fids
        .union(&wt_modified_fids)
        .copied()
        .collect();
    let changed_sources: Vec<ChangedSource<'_>> = wt_extracted
        .iter()
        .map(|(fid, _, ext, bytes)| ChangedSource {
            file: *fid,
            extracted: ext,
            source: bytes,
        })
        .collect();
    let synth_plan = keys::overlay_context(&main_db, &changed_sources, &tombstoned_file_ids)?;
    let overlay_files =
        allocate_files_symbols(&mut overlay_alloc, &alloc_slices, &synth_plan.anchors);
    let overlay_fids: HashSet<FileId> = overlay_files.iter().map(|f| f.file_id).collect();

    // O(dirty) resolution of worktree-changed files against mmap `base_snap` + targeted
    // `main_db` lookups (zero full-repo SQLite scan!).
    let tracked_meta: HashMap<FileId, (&str, PackageId, u8)> = main_files
        .iter()
        .map(|(path, info)| (info.file_id, (path.as_str(), info.pkg_id, info.language)))
        .collect();
    let context_fids: HashSet<FileId> = synth_plan
        .context
        .union(&route_plan.context)
        .copied()
        .filter(|f| !overlay_fids.contains(f) && !tombstoned_file_ids.contains(f))
        .collect();
    let context = read_dependent_files(
        &mut reader,
        context_fids.iter().map(|&f| (f, true)),
        &synth_plan.anchors,
    );
    let mut linked_files = overlay_files.clone();
    linked_files.extend(load_dependent_files(&main_db, &context)?);
    linked_files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let sliced_out: HashSet<FileId> = tombstoned_file_ids
        .iter()
        .chain(context.keys())
        .copied()
        .collect();
    let (mut combined_files, preserved_contracts, stored_nodes) = load_snapshot_slice_for_dirty_files(
        &canonical_wt,
        &main_db,
        &base_snap,
        main_delta.as_ref(),
        &packages,
        &tracked_meta,
        &linked_files,
        &sliced_out,
        &context_fids,
        &[],
        &effective_packs,
    )?;
    combined_files.extend(linked_files);
    combined_files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let resolution = resolve_workspace_with_allocator(
        &canonical_wt,
        &packages,
        &combined_files,
        &[],
        &ResolveScope {
            target_files: Some(&overlay_fids),
            preserved_contracts: Some(&preserved_contracts),
            stored_nodes: Some(&stored_nodes),
            oversized_keys: Some(&synth_plan.oversized),
            active_packs: &effective_packs,
            namesakes: &route_plan.namesakes,
            repo_prefixes: &main_repo_prefixes,
        },
        &mut overlay_alloc,
    )?;

    // Determine next `overlay_seq`.
    let prev_seq = if wt_manifest_path.exists() {
        WorktreeManifest::read_from(&wt_manifest_path)
            .map(|m| m.overlay_seq)
            .unwrap_or(0)
    } else {
        0
    };
    let next_seq = prev_seq.saturating_add(1);

    // Build Bit-31 `DeltaGraph` overlay!
    let mut builder =
        DeltaGraphBuilder::new_overlay(main_manifest.epoch, main_manifest.nonce, next_seq);

    // Map `(file_id, kind, qualified_name, arity) -> overlay NodeId` (exact) and
    // `(file_id, kind, qualified_name) -> Option<NodeId>` (unique fallback when signature/arity
    // changed in the worktree) so surviving base callers stay wired across signature edits.
    let mut overlay_sym_lookup: HashMap<(FileId, NodeKind, String, u8), NodeId> = HashMap::new();
    let mut overlay_sym_by_qname: HashMap<(FileId, NodeKind, String), Option<NodeId>> =
        HashMap::new();
    let mut record_overlay_sym = |sym: &AllocatedSymbol| {
        overlay_sym_lookup.insert(
            (sym.file_id, sym.kind, sym.qualified_name.clone(), sym.arity),
            sym.nid,
        );
        overlay_sym_by_qname
            .entry((sym.file_id, sym.kind, sym.qualified_name.clone()))
            .and_modify(|slot| *slot = None)
            .or_insert(Some(sym.nid));
    };
    let mut overlay_node_count = 0usize;
    for file in &overlay_files {
        for sym in &file.nodes {
            debug_assert!(sym.nid.is_overlay(), "worktree overlay node must have Bit-31 set");
            builder.add_node(sym.to_node_record());
            overlay_node_count += 1;
            record_overlay_sym(sym);
        }
    }
    for sym in &resolution.synthesized_nodes {
        debug_assert!(sym.nid.is_overlay(), "worktree overlay route node must have Bit-31 set");
        builder.add_node(sym.to_node_record());
        overlay_node_count += 1;
        record_overlay_sym(sym);
    }

    let main_stacked = StackedGraph::new(base_snap.clone(), main_delta.clone(), None)?;
    // Zero-alloc scan of base `file_id` column + live `main_delta` additions:
    // materialize ONLY tombstoned main nodes!
    let mut tombstoned_nids: HashSet<NodeId> = HashSet::new();
    let mut base_to_overlay_rewire: Vec<(NodeId, NodeId)> = Vec::new();
    let mut rewire_seen: HashSet<NodeId> = HashSet::new();
    let mut record_tombstone = |main_node: NodeRecord| {
        if !rewire_seen.insert(main_node.nid) {
            return;
        }
        builder.tombstone(main_node.nid);
        tombstoned_nids.insert(main_node.nid);
        let new_overlay = overlay_sym_lookup
            .get(&(
                main_node.file_id,
                main_node.kind,
                main_node.qualified_name.clone(),
                main_node.arity,
            ))
            .copied()
            .or_else(|| {
                overlay_sym_by_qname
                    .get(&(main_node.file_id, main_node.kind, main_node.qualified_name.clone()))
                    .copied()
                    .flatten()
            });
        if let Some(new_overlay_nid) = new_overlay {
            base_to_overlay_rewire.push((main_node.nid, new_overlay_nid));
        }
    };
    for base_node in base_snap.node_records_matching_files(|fid| tombstoned_file_ids.contains(&fid)) {
        if main_stacked.contains_node(base_node.nid) {
            record_tombstone(base_node);
        }
    }
    if let Some(delta) = &main_delta {
        for dnode in delta.added_nodes.values() {
            if !delta.tombstone_nids.contains(dnode.nid.raw())
                && tombstoned_file_ids.contains(&dnode.file_id)
            {
                record_tombstone(dnode.clone());
            }
        }
    }

    let mut overlay_edge_count = 0usize;
    for edge in &resolution.edges {
        if tombstoned_nids.contains(&edge.src) || tombstoned_nids.contains(&edge.dst) {
            continue;
        }
        builder.add_edge(CsrEdgeInput {
            src: edge.src,
            dst: edge.dst,
            kind: edge.kind,
            flags: edge.flags,
            callsite_line: edge.callsite_line,
            confidence: edge.confidence,
        });
        overlay_edge_count += 1;
    }

    // Re-wire surviving main callers (`a -> old_main_nid` becomes `a -> new_overlay_nid`).
    // Skip `EdgeFlags::CROSS_TIER`: contract-derived edges are emitted fresh by Pass 4
    // (with full `OverlayEdgeMeta` route labels) so stale base routes never revive.
    for (old_base_nid, new_overlay_nid) in base_to_overlay_rewire {
        for rev in main_stacked.reverse_neighbors(old_base_nid) {
            if rev.flags.contains(EdgeFlags::CROSS_TIER) {
                continue;
            }
            let caller = rev.peer;
            if !tombstoned_nids.contains(&caller) {
                builder.add_edge(CsrEdgeInput {
                    src: caller,
                    dst: new_overlay_nid,
                    kind: rev.kind,
                    flags: rev.flags,
                    callsite_line: rev.callsite_line,
                    confidence: rev.confidence,
                });
                overlay_edge_count += 1;
            }
        }
    }

    let overlay_graph = builder.build();
    // Without a state file the next sync does the full work, also after a crash between the writes.
    if state_path.exists() {
        fs::remove_file(&state_path)?;
    }
    overlay_graph.write_atomic(&overlay_path)?;

    // Materialize `<wt_pano>/overlay.db` so multi-word `find` BM25 (`nodes_fts`,
    // `file_content_fts`) reflects worktree additions, edits, and deletions identically to a
    // fresh `pano index` while keeping `main`'s `panograph.db` 100% read-only.
    if wt_extracted.is_empty() && wt_deleted_fids.is_empty() && main_delta.is_none() {
        if overlay_db_path.exists() {
            let _ = fs::remove_file(&overlay_db_path);
        }
    } else {
        let mut base_fids = base_snap.all_file_ids();
        if let Some(d) = &main_delta {
            for rec in d.added_nodes.values() {
                if !d.tombstone_nids.contains(rec.nid.raw()) {
                    base_fids.insert(rec.file_id);
                }
            }
        }
        let mut hide_fids: HashSet<FileId> = tombstoned_file_ids.clone();
        for of in &overlay_files {
            hide_fids.insert(of.file_id);
        }
        for info in main_files.values() {
            if !base_fids.contains(&info.file_id) {
                hide_fids.insert(info.file_id);
            }
        }
        let tmp_db_path = wt_pano.join(format!("overlay.db.tmp.{next_seq}"));
        let ov_db = main_db.clone_to_temp_single_file(&tmp_db_path)?;
        let now_secs = unix_timestamp_secs();
        let mut synth_by_fid: HashMap<FileId, Vec<&AllocatedSymbol>> = HashMap::new();
        for sym in &resolution.synthesized_nodes {
            synth_by_fid.entry(sym.file_id).or_default().push(sym);
        }
        let bytes_by_fid: HashMap<FileId, (&ExtractedFile, &[u8])> = wt_extracted
            .iter()
            .map(|(fid, _, ext, bytes)| (*fid, (ext, bytes.as_slice())))
            .collect();
        {
            let tx = DbTxGuard::begin(&ov_db)?;
            {
                let mut del_nodes = ov_db
                    .conn()
                    .prepare_cached("DELETE FROM nodes WHERE file_id = ?1")?;
                let mut del_files = ov_db
                    .conn()
                    .prepare_cached("DELETE FROM files WHERE file_id = ?1")?;
                let mut del_contracts = ov_db
                    .conn()
                    .prepare_cached("DELETE FROM contracts WHERE file_id = ?1")?;
                for &fid in &hide_fids {
                    let raw = i64::from(fid.raw());
                    del_contracts.execute(params![raw])?;
                    del_nodes.execute(params![raw])?;
                    del_files.execute(params![raw])?;
                    ov_db.delete_file_content_fts_by_id(fid)?;
                }
            }
            for of in &overlay_files {
                let Some(&(ext, source_bytes)) = bytes_by_fid.get(&of.file_id) else {
                    continue;
                };
                let extra_nodes = synth_by_fid
                    .get(&of.file_id)
                    .map_or(&[][..], Vec::as_slice);
                let total_nodes = of.nodes.len().saturating_add(extra_nodes.len());
                ov_db.upsert_file(&FileRecord {
                    file_id: of.file_id,
                    path: of.rel_path.clone(),
                    pkg_id: of.pkg_id,
                    content_hash: ext.content_hash.to_vec(),
                    git_blob_oid: None,
                    language: of.lang_code,
                    size: i64::try_from(source_bytes.len()).unwrap_or(i64::MAX),
                    modified_at: now_secs,
                    indexed_at: now_secs,
                    node_count: u32::try_from(total_nodes).unwrap_or(u32::MAX),
                    flags: 0,
                    errors: None,
                    scip_doc_hash: None,
                })?;
                for sym in &of.nodes {
                    ov_db.upsert_node(&symbol_to_node_row(sym))?;
                }
                for sym in extra_nodes {
                    ov_db.upsert_node(&symbol_to_node_row(sym))?;
                }
                insert_file_fts_and_bm25_stats(
                    &ov_db,
                    of.file_id,
                    &of.rel_path,
                    of.is_test_file,
                    &of.file_facts,
                    of.nodes
                        .iter()
                        .chain(extra_nodes.iter().copied())
                        .map(|n| (n.kind, n.name.as_str(), n.signature.as_deref(), n.docstring.as_deref())),
                    source_bytes,
                )?;
                let surface_blob = encode_surface(&PersistedFileSurface::from_resolved(of))?;
                ov_db.upsert_file_surface(of.file_id, &surface_blob)?;
            }
            ov_db.conn().execute_batch(
                "INSERT INTO nodes_fts(nodes_fts) VALUES('rebuild');
                 INSERT INTO file_content_fts(file_content_fts) VALUES('optimize');",
            )?;
            for c in &resolution.contracts {
                if overlay_fids.contains(&c.file_id) {
                    ov_db.insert_contract(c)?;
                }
            }
            for (&fid, dep_hashes) in &resolution.file_deps {
                if overlay_fids.contains(&fid) {
                    ov_db.replace_file_deps(fid, dep_hashes)?;
                }
            }
            tx.commit()?;
        }
        drop(ov_db);
        fs::rename(&tmp_db_path, &overlay_db_path)?;
    }

    let mut tombstoned_fids_sorted: Vec<u32> =
        tombstoned_file_ids.iter().map(|f| f.raw()).collect();
    tombstoned_fids_sorted.sort_unstable();
    let mut added_files: Vec<(u32, String)> = overlay_files
        .iter()
        .map(|f| (f.file_id.raw(), f.rel_path.clone()))
        .collect();
    added_files.sort_unstable();
    let mut overlay_edge_meta: Vec<pano_storage::OverlayEdgeMeta> = Vec::new();
    for edge in &resolution.edges {
        if tombstoned_nids.contains(&edge.src) || tombstoned_nids.contains(&edge.dst) {
            continue;
        }
        if let Some(meta) = &edge.meta {
            overlay_edge_meta.push(pano_storage::OverlayEdgeMeta {
                src: edge.src,
                dst: edge.dst,
                kind: edge.kind as u8,
                callsite_line: edge.callsite_line,
                metadata_json: meta.metadata_json.clone(),
                synth_by: meta.synth_by.clone(),
                registered_at: meta.registered_at,
            });
        }
    }
    let overlay_unresolved_refs: Vec<pano_storage::UnresolvedRefRecord> = resolution
        .unresolved_refs
        .iter()
        .filter(|u| !tombstoned_nids.contains(&u.from_nid))
        .map(|u| u.to_record())
        .collect();
    let overlay_meta = OverlayMeta {
        base_epoch: main_manifest.epoch,
        overlay_seq: next_seq,
        tombstoned_file_ids: tombstoned_fids_sorted,
        added_files,
        contracts: resolution.contracts,
        edge_meta: overlay_edge_meta,
        unresolved_refs: overlay_unresolved_refs,
        packages: config_changed.then(|| to_package_records(&packages)),
    };
    overlay_meta.write_atomic(&meta_path)?;

    let wt_manifest = WorktreeManifest {
        base_epoch: main_manifest.epoch,
        base_nonce: main_manifest.nonce,
        overlay_seq: next_seq,
        repo_fingerprint: main_manifest.repo_fingerprint.clone(),
        base_commit_oid: wt_discovery
            .head_oid
            .unwrap_or_else(|| main_manifest.base_commit_oid.clone()),
        pinned_base_rel: format!("base/graph.{}.cg", main_manifest.epoch),
        pinned_delta_rel: expected_delta_rel,
        base_prefix: normalized_prefix.clone(),
        base_root: normalized_prefix
            .as_ref()
            .map(|_| canonical_main.display().to_string()),
    };
    wt_manifest.write_atomic(&wt_manifest_path)?;
    let state = OverlayState {
        hash: state_hash,
        overlay_seq: next_seq,
        overlay_nodes: overlay_node_count,
        overlay_edges: overlay_edge_count,
        tombstoned_nodes: tombstoned_nids.len(),
    };
    let staged = wt_pano.join(format!("{OVERLAY_STATE_FILE}.tmp"));
    fs::write(&staged, serde_json::to_vec(&state)?)?;
    fs::rename(&staged, &state_path)?;

    Ok(OverlayReport {
        worktree_root: canonical_wt,
        main_root: canonical_main,
        base_epoch: main_manifest.epoch,
        base_nonce: main_manifest.nonce,
        overlay_seq: next_seq,
        changed_files,
        deleted_files: wt_deleted_fids.len(),
        overlay_nodes: overlay_node_count,
        overlay_edges: overlay_edge_count,
        tombstoned_nodes: tombstoned_nids.len(),
        pinned_base_path,
        overlay_path,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

/// Find untouched base files that own a contract or `NodeKind::Route` whose target handler node
/// lives inside `tombstoned_fids`. Because a linked worktree tombstones base `NodeId`s for every
/// modified/deleted file into Bit-31 overlay IDs, these contract-owning files must re-resolve
/// alongside the modified handler so `overlay.db::contracts` and `CROSS_TIER` consumer edges
/// re-bind cleanly to the new overlay handler `NodeId`.
fn worktree_contract_owner_files(
    main_db: &PanoDb,
    tombstoned_fids: &HashSet<FileId>,
) -> Result<Vec<FileId>> {
    if tombstoned_fids.is_empty() {
        return Ok(Vec::new());
    }
    let mut owners: HashSet<FileId> = HashSet::new();
    let mut cstmt = main_db.conn().prepare_cached(
        "SELECT DISTINCT c.file_id
         FROM contracts c
         JOIN nodes n ON n.nid = c.nid
         WHERE n.file_id = ?1",
    )?;
    let mut rstmt = main_db.conn().prepare_cached(
        "SELECT DISTINCT rn.file_id
         FROM edges e
         JOIN nodes rn ON rn.nid = e.src
         JOIN nodes hn ON hn.nid = e.dst
         WHERE rn.kind = ?1 AND hn.file_id = ?2",
    )?;
    let route_kind = i64::from(NodeKind::Route as u8);
    for &tfid in tombstoned_fids {
        let raw = i64::from(tfid.raw());
        for row in cstmt.query_map(params![raw], |r| Ok(FileId(r.get::<_, u32>(0)?)))? {
            let cfid = row?;
            if !tombstoned_fids.contains(&cfid) {
                owners.insert(cfid);
            }
        }
        for row in rstmt.query_map(params![route_kind, raw], |r| Ok(FileId(r.get::<_, u32>(0)?)))? {
            let rfid = row?;
            if !tombstoned_fids.contains(&rfid) {
                owners.insert(rfid);
            }
        }
    }
    let mut out: Vec<FileId> = owners.into_iter().collect();
    out.sort_unstable();
    Ok(out)
}

/// Read-only check reporting whether the working tree (main checkout or linked worktree) has
/// unsynced file additions, modifications, deletions, or ignore-rule drift relative to the index.
///
/// Writes nothing and acquires no lock. Used by `pano status --json` and `pano check --status --json`
/// so stale repositories report `FreshnessMode::NotSynced` instead of `Fresh`.
pub fn has_unsynced_changes(cwd: &Path, config: &EffectiveConfig) -> Result<bool> {
    struct TrackedRow {
        file_id: FileId,
        content_hash: Vec<u8>,
        size: i64,
        modified_at: i64,
    }
    let load_files = |db: &PanoDb| -> Result<HashMap<String, TrackedRow>> {
        let mut out = HashMap::new();
        let mut stmt = db
            .conn()
            .prepare_cached("SELECT file_id, path, content_hash, size, modified_at FROM files")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(1)?,
                TrackedRow {
                    file_id: FileId(r.get::<_, u32>(0)?),
                    content_hash: r.get::<_, Vec<u8>>(2)?,
                    size: r.get::<_, i64>(3)?,
                    modified_at: r.get::<_, i64>(4)?,
                },
            ))
        })?;
        for row in rows {
            let (path, info) = row?;
            out.insert(path, info);
        }
        Ok(out)
    };

    let resolved = resolve_index_root(cwd)?;
    let discovery = resolved.discovery();
    let repo_root = resolved.index_root();
    let canonical_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());

    if let ResolvedIndex::WorktreeOverlay {
        wt_root,
        base_root,
        base_prefix,
        ..
    } = &resolved
    {
        let canonical_wt = fs::canonicalize(wt_root).unwrap_or_else(|_| wt_root.clone());
        let canonical_main = fs::canonicalize(base_root).unwrap_or_else(|_| base_root.clone());
        let main_pano = canonical_main.join(".panograph");
        let wt_pano = canonical_wt.join(".panograph");
        let main_manifest_path = main_pano.join(CURRENT_MANIFEST_FILE);
        if !main_manifest_path.is_file() {
            return Ok(true);
        }
        let mapper = if base_prefix.is_some() {
            DualRootMapper::with_overlay(
                canonical_main.clone(),
                base_prefix.clone(),
                canonical_wt.clone(),
            )
        } else {
            DualRootMapper::single(canonical_wt.clone())
        };
        let prefix_slash = base_prefix
            .as_ref()
            .map(|p| format!("{}/", p.trim_matches('/')));
        let main_manifest = CurrentManifest::read_from(&main_manifest_path)?;
        let main_db = open_db_ro(&main_pano.join("panograph.db"), &RoOpenOptions::default())?;
        let main_files = load_files(&main_db)?;

        let ignore_stack =
            IgnoreStack::from_effective_config(&canonical_wt, discovery.common_dir(), config)?;
        let walk = ignore_stack.walk_files()?;
        let (wt_ws_cfg_fp, config_changed) = if let Some(pfx) = base_prefix {
            let child_fp =
                child_config_fingerprint(&canonical_wt, &walk.files, pfx, &[], &ignore_stack)?;
            let stored = load_repo_config_fps(&main_db);
            let changed = stored.get(pfx).is_none_or(|prev| prev != &child_fp);
            (child_fp, changed)
        } else {
            let (_packages, fp) = compute_workspace_config_fingerprint_with_repos(
                &canonical_wt,
                &walk.files,
                &[],
                &walk.nested_repos,
                Some(&ignore_stack),
            )?;
            let changed =
                main_db.get_metadata(META_WORKSPACE_CONFIG)?.as_deref() != Some(fp.as_str());
            (fp, changed)
        };

        let walked_umb: Vec<String> = walk
            .files
            .iter()
            .map(|rel| mapper.to_umbrella_rel(rel))
            .collect();
        let mut wt_seen_paths: HashSet<&str> = HashSet::with_capacity(walked_umb.len());
        let mut wt_stats: Vec<(&str, i64, i64)> = Vec::new();
        for (wt_rel, umb_rel) in walk
            .files
            .iter()
            .zip(walked_umb.iter())
            .filter(|(rel, _)| is_supported_path_with_toml(rel.as_str(), config.index.toml))
        {
            wt_seen_paths.insert(umb_rel.as_str());
            let abs = canonical_wt.join(wt_rel);
            let Ok(meta) = fs::metadata(&abs) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let mtime_ns = metadata_mtime_ns(&meta);
            let file_size = i64::try_from(meta.len()).unwrap_or(i64::MAX);
            match main_files.get(umb_rel.as_str()) {
                Some(info) if info.size == file_size && info.modified_at == mtime_ns => {}
                _ => wt_stats.push((umb_rel.as_str(), file_size, mtime_ns)),
            }
        }
        wt_stats.sort_unstable();
        let mut deleted: Vec<u32> = main_files
            .iter()
            .filter(|(rel, _)| {
                prefix_slash
                    .as_deref()
                    .is_none_or(|p| rel.starts_with(p))
                    && !wt_seen_paths.contains(rel.as_str())
            })
            .map(|(_, info)| info.file_id.raw())
            .collect();
        deleted.sort_unstable();

        // Clean worktree with zero diffs vs main base needs no overlay yet.
        let overlay_path = wt_pano.join("overlay.cg");
        let meta_path = wt_pano.join(OVERLAY_META_FILE);
        let wt_manifest_path = wt_pano.join(WORKTREE_MANIFEST_FILE);
        let state_path = wt_pano.join(OVERLAY_STATE_FILE);
        if !overlay_path.is_file() {
            if config_changed {
                return Ok(true);
            }
            if !deleted.is_empty() {
                return Ok(true);
            }
            for &(umb_rel, file_size, _) in &wt_stats {
                let Some(abs) = mapper.resolve_disk_path(umb_rel) else {
                    continue;
                };
                let Ok(bytes) = fs::read(&abs) else {
                    continue;
                };
                match main_files.get(umb_rel) {
                    None => return Ok(true),
                    Some(info)
                        if file_size != info.size
                            || blake3::hash(&bytes).as_bytes().as_slice()
                                != info.content_hash.as_slice() =>
                    {
                        return Ok(true);
                    }
                    Some(_) => {}
                }
            }
            return Ok(false);
        }

        let state_hash = compute_worktree_state_hash(
            &main_manifest,
            &discovery.head_oid,
            &hex_encode(&ignore_stack.fingerprint_loaded_sources()),
            &wt_ws_cfg_fp,
            &deleted,
            &wt_stats,
        )?;
        let expected_delta_rel = main_manifest
            .delta_graph_filename()
            .map(|n| format!("base/{n}"));
        let fresh = if meta_path.is_file()
            && let Ok(wt_manifest) = WorktreeManifest::read_from(&wt_manifest_path)
            && (wt_manifest.base_epoch, wt_manifest.base_nonce)
                == (main_manifest.epoch, main_manifest.nonce)
            && wt_manifest.pinned_delta_rel == expected_delta_rel
            && let Some(state) = fs::read(&state_path)
                .ok()
                .and_then(|raw| serde_json::from_slice::<OverlayState>(&raw).ok())
        {
            state.hash == state_hash && state.overlay_seq == wt_manifest.overlay_seq
        } else {
            false
        };
        return Ok(!fresh);
    }

    let pano_dir = canonical_root.join(".panograph");
    let manifest_path = pano_dir.join(CURRENT_MANIFEST_FILE);
    if !manifest_path.is_file() {
        return Ok(true);
    }
    let db = open_db_ro(&pano_dir.join("panograph.db"), &RoOpenOptions::default())?;
    let ignore_stack =
        IgnoreStack::from_effective_config(&canonical_root, discovery.common_dir(), config)?;
    let new_ignore_fp_hex = hex_encode(&ignore_stack.fingerprint_loaded_sources());
    if let Some(stored_fp) = db.get_metadata("ignore_fingerprint")?
        && stored_fp != new_ignore_fp_hex
    {
        return Ok(true);
    }
    let walk = ignore_stack.walk_files()?;
    let (_packages, ws_cfg_fp) = compute_workspace_config_fingerprint_with_repos(
        &canonical_root,
        &walk.files,
        &[],
        &walk.nested_repos,
        Some(&ignore_stack),
    )?;
    if db.get_metadata(META_WORKSPACE_CONFIG)?.as_deref() != Some(ws_cfg_fp.as_str())
        || db.get_metadata(META_TOML_INDEX_MODE)?.as_deref() != Some(config.index.toml.as_str())
    {
        return Ok(true);
    }
    let tracked_by_path = load_files(&db)?;

    let mut seen_count = 0usize;
    for rel_path in walk
        .files
        .iter()
        .map(String::as_str)
        .filter(|p| is_supported_path_with_toml(p, config.index.toml))
    {
        let abs = canonical_root.join(rel_path);
        let Ok(meta) = fs::metadata(&abs) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        seen_count += 1;
        let mtime_ns = metadata_mtime_ns(&meta);
        let file_size = i64::try_from(meta.len()).unwrap_or(i64::MAX);
        match tracked_by_path.get(rel_path) {
            None => return Ok(true),
            Some(tf) => {
                if mtime_ns == tf.modified_at && file_size == tf.size {
                    continue;
                }
                if file_size != tf.size {
                    return Ok(true);
                }
                if let Ok(bytes) = fs::read(&abs)
                    && blake3::hash(&bytes).as_bytes().as_slice() != tf.content_hash.as_slice()
                {
                    return Ok(true);
                }
            }
        }
    }
    Ok(seen_count != tracked_by_path.len())
}

/// Contents of [`OVERLAY_STATE_FILE`].
#[derive(Debug, Serialize, Deserialize)]
struct OverlayState {
    /// Hash of everything that the overlay depends on.
    hash: String,
    overlay_seq: u32,
    overlay_nodes: usize,
    overlay_edges: usize,
    tombstoned_nodes: usize,
}

fn to_package_records(packages: &[DiscoveredPackage]) -> Vec<PackageRecord> {
    packages
        .iter()
        .map(|pkg| PackageRecord {
            pkg_id: pkg.id,
            name: pkg.name.clone(),
            root_path: pkg.root_path.clone(),
            ecosystem: pkg.ecosystem.as_str().to_owned(),
            manifest_rel: pkg.manifest_rel.clone(),
            flags: 0,
        })
        .collect()
}

/// Deterministic semantic fingerprint of everything outside indexed source files that affects
/// package assignment, alias resolution, or framework contract extraction:
/// discovered packages (`Cargo.toml`/`package.json`/`pyproject.toml`/`go.mod`), inter-package
/// links, resolved `tsconfig.json`/`jsconfig.json` path aliases (including transitive `extends`),
/// manifest-declared framework packs, and repo-local `.panograph/frameworks/*.toml`.
fn load_nested_repos(db: &PanoDb) -> Vec<NestedRepoEntry> {
    db.get_metadata(META_NESTED_REPOS)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<Vec<NestedRepoEntry>>(&raw).ok())
        .unwrap_or_default()
}

fn load_repo_config_fps(db: &PanoDb) -> BTreeMap<String, String> {
    db.get_metadata(META_REPO_CONFIG_FPS)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<BTreeMap<String, String>>(&raw).ok())
        .unwrap_or_default()
}

fn load_packages_from_db(db: &PanoDb) -> Vec<DiscoveredPackage> {
    let mut out = Vec::new();
    let Ok(mut stmt) = db
        .conn()
        .prepare("SELECT pkg_id, name, root_path, ecosystem, manifest_rel FROM packages ORDER BY pkg_id")
    else {
        return out;
    };
    let rows = stmt.query_map([], |r| {
        let eco_str: String = r.get(3)?;
        let ecosystem = match eco_str.as_str() {
            "cargo" => PackageEcosystem::Cargo,
            "pnpm" => PackageEcosystem::Pnpm,
            "npm" => PackageEcosystem::Npm,
            "go" => PackageEcosystem::Go,
            "python" => PackageEcosystem::Python,
            _ => PackageEcosystem::Generic,
        };
        Ok(DiscoveredPackage {
            id: PackageId(r.get::<_, u32>(0)?),
            name: r.get(1)?,
            root_path: r.get(2)?,
            ecosystem,
            manifest_rel: r.get(4)?,
        })
    });
    if let Ok(rows) = rows {
        for pkg in rows.flatten() {
            out.push(pkg);
        }
    }
    out
}

fn splice_packages_for_prefix(
    wt_root: &Path,
    prefix: &str,
    main_packages: &[DiscoveredPackage],
    ignore_stack: &IgnoreStack,
) -> Result<Vec<DiscoveredPackage>> {
    let prefix_slash = format!("{prefix}/");
    let mut kept: Vec<DiscoveredPackage> = Vec::new();
    let mut main_under_prefix: BTreeMap<(String, String, PackageEcosystem, String), PackageId> =
        BTreeMap::new();
    let mut max_id: u32 = 0;

    for pkg in main_packages {
        max_id = max_id.max(pkg.id.raw());
        if pkg.root_path == prefix || pkg.root_path.starts_with(&prefix_slash) {
            let stable_name = if pkg.manifest_rel.is_empty() && pkg.ecosystem == PackageEcosystem::Generic {
                "<generic-root>".to_string()
            } else {
                pkg.name.clone()
            };
            main_under_prefix.insert(
                (pkg.root_path.clone(), stable_name, pkg.ecosystem, pkg.manifest_rel.clone()),
                pkg.id,
            );
        } else {
            kept.push(pkg.clone());
        }
    }

    let wt_pkgs = normalize_packages(
        wt_root,
        discover_packages_for_umbrella(wt_root, &[], Some(ignore_stack))?,
    );
    let mut next_id = max_id.saturating_add(1);
    for mut pkg in wt_pkgs {
        pkg.root_path = if pkg.root_path.is_empty() {
            prefix.to_string()
        } else {
            format!("{prefix}/{}", pkg.root_path)
        };
        if !pkg.manifest_rel.is_empty() {
            pkg.manifest_rel = format!("{prefix}/{}", pkg.manifest_rel);
        }
        let stable_name = if pkg.manifest_rel.is_empty() && pkg.ecosystem == PackageEcosystem::Generic {
            "<generic-root>".to_string()
        } else {
            pkg.name.clone()
        };
        let key = (
            pkg.root_path.clone(),
            stable_name,
            pkg.ecosystem,
            pkg.manifest_rel.clone(),
        );
        if let Some(&existing_id) = main_under_prefix.get(&key) {
            pkg.id = existing_id;
        } else {
            pkg.id = PackageId(next_id);
            next_id = next_id.saturating_add(1);
        }
        kept.push(pkg);
    }
    kept.sort_by_key(|p| p.id.raw());
    Ok(kept)
}

fn child_config_fingerprint(
    child_root: &Path,
    child_files: &[String],
    prefix: &str,
    extra_deps: &[String],
    ignore_stack: &IgnoreStack,
) -> Result<String> {
    let (_pkgs, fp) = compute_workspace_config_fingerprint_with_repos(
        child_root,
        child_files,
        extra_deps,
        &[],
        Some(ignore_stack),
    )?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"child-cfg-v1\0");
    hasher.update(prefix.as_bytes());
    hasher.update(b"\0");
    hasher.update(fp.as_bytes());
    Ok(hasher.finalize().to_hex().to_string())
}

fn compute_per_repo_config_fps(
    umbrella_root: &Path,
    umbrella_files: &[String],
    nested_repos: &[NestedRepoEntry],
    ignore_stack: Option<&IgnoreStack>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for nested in nested_repos {
        let child_root = umbrella_root.join(&nested.prefix);
        if !child_root.is_dir() {
            continue;
        }
        let prefix_slash = format!("{}/", nested.prefix);
        let child_files: Vec<String> = umbrella_files
            .iter()
            .filter_map(|p| p.strip_prefix(&prefix_slash).map(ToString::to_string))
            .collect();
        if let Ok((_pkgs, fp)) = compute_workspace_config_fingerprint_with_repos(
            &child_root,
            &child_files,
            &[],
            &[],
            ignore_stack,
        ) {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"child-cfg-v1\0");
            hasher.update(nested.prefix.as_bytes());
            hasher.update(b"\0");
            hasher.update(fp.as_bytes());
            out.insert(nested.prefix.clone(), hasher.finalize().to_hex().to_string());
        }
    }
    out
}

fn compute_workspace_config_fingerprint_with_repos(
    repo_root: &Path,
    walked_files: &[String],
    extra_deps: &[String],
    nested_repos: &[NestedRepoEntry],
    ignore_stack: Option<&IgnoreStack>,
) -> Result<(Vec<DiscoveredPackage>, String)> {
    let packages = normalize_packages(
        repo_root,
        discover_packages_for_umbrella(repo_root, nested_repos, ignore_stack)?,
    );
    let links_fp = PackageLinks::load(repo_root, &packages).fingerprint();
    let aliases_fp = WorkspaceTsAliases::load(
        repo_root,
        &packages,
        walked_files.iter().map(String::as_str),
    )
    .fingerprint();

    let mut registry = PackRegistry::with_builtins()?;
    let _ = registry.load_from_repo(repo_root)?;
    for nested in nested_repos {
        let _ = registry.load_from_repo(&repo_root.join(&nested.prefix));
    }
    let deps = discover_dependencies(repo_root, &packages, &[], extra_deps);
    let mut active_pack_ids: Vec<String> = registry
        .active_packs(&deps)
        .into_iter()
        .map(|p| p.id.clone())
        .collect();
    active_pack_ids.sort();
    active_pack_ids.dedup();

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"workspace-config-v1");
    for nested in nested_repos {
        hasher.update(b"\x1a");
        hasher.update(nested.prefix.as_bytes());
        hasher.update(if nested.is_submodule { b"\x01" } else { b"\x00" });
    }
    for pkg in &packages {
        hasher.update(b"\x1e");
        hasher.update(&pkg.id.raw().to_le_bytes());
        hasher.update(b"\x1f");
        // A manifest-less fallback package takes its name from the checkout directory basename
        // (e.g. `main` vs `wt-feature`); normalize it so linked worktrees do not falsely trigger
        // `config_changed` on every edit.
        let stable_name = if pkg.manifest_rel.is_empty() && pkg.ecosystem == PackageEcosystem::Generic {
            "<generic-root>"
        } else {
            pkg.name.as_str()
        };
        hasher.update(stable_name.as_bytes());
        hasher.update(b"\x1f");
        hasher.update(pkg.ecosystem.as_str().as_bytes());
        hasher.update(b"\x1f");
        hasher.update(pkg.root_path.as_bytes());
        hasher.update(b"\x1f");
        hasher.update(pkg.manifest_rel.as_bytes());
    }
    hasher.update(b"\x1d");
    hasher.update(links_fp.as_bytes());
    hasher.update(b"\x1d");
    hasher.update(aliases_fp.as_bytes());
    hasher.update(b"\x1d");
    for pid in &active_pack_ids {
        hasher.update(pid.as_bytes());
        hasher.update(b"\x1f");
    }
    let mut pack_dirs: Vec<(String, PathBuf)> =
        vec![(String::new(), repo_root.join(".panograph/frameworks"))];
    for nested in nested_repos {
        pack_dirs.push((
            format!("{}/", nested.prefix),
            repo_root.join(&nested.prefix).join(".panograph/frameworks"),
        ));
    }
    let mut pack_files: Vec<(String, Vec<u8>)> = pack_dirs
        .into_iter()
        .flat_map(|(pfx, dir)| {
            fs::read_dir(dir)
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(move |entry| {
                    let path = entry.path();
                    let bytes = fs::read(&path).ok()?;
                    Some((format!("{pfx}{}", entry.file_name().to_string_lossy()), bytes))
                })
                .collect::<Vec<_>>()
        })
        .collect();
    pack_files.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, bytes) in pack_files {
        hasher.update(b"\x1c");
        hasher.update(name.as_bytes());
        hasher.update(b"\x1f");
        hasher.update(blake3::hash(&bytes).as_bytes());
    }
    Ok((packages, hasher.finalize().to_hex().to_string()))
}

/// Shared state hash for `sync_worktree_overlay` and `has_unsynced_changes` so a freshly synced
/// linked worktree always reports `fresh` in `pano status`.
fn compute_worktree_state_hash(
    main_manifest: &CurrentManifest,
    head_oid: &Option<String>,
    ignore_fp_hex: &str,
    ws_cfg_fp: &str,
    deleted_sorted: &[u32],
    wt_stats_sorted: &[(&str, i64, i64)],
) -> Result<String> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"wt-overlay-v4");
    hasher.update(&serde_json::to_vec(&(
        main_manifest.epoch,
        main_manifest.nonce,
        main_manifest.delta_seq,
        &VersionEnvelope::current(),
        head_oid,
        ignore_fp_hex,
        ws_cfg_fp,
    ))?);
    hasher.update(&serde_json::to_vec(&(deleted_sorted, wt_stats_sorted))?);
    Ok(hasher.finalize().to_hex().to_string())
}

/// Open the active [`StackedGraph`] for a main checkout (`current.manifest` + optional `delta.cg`)
/// or a linked worktree (`worktree.manifest` + pinned `base/graph.<epoch>.cg` + `overlay.cg`).
pub fn open_stacked_graph(repo_or_wt_root: &Path) -> Result<StackedGraph> {
    let pano_dir = repo_or_wt_root.join(".panograph");
    let wt_manifest_path = pano_dir.join(WORKTREE_MANIFEST_FILE);
    if wt_manifest_path.exists() {
        let wt_manifest = WorktreeManifest::read_from(&wt_manifest_path)?;
        let base_path = pano_dir.join(&wt_manifest.pinned_base_rel);
        let base = CgSnapshot::open(&base_path)?;
        let delta = match &wt_manifest.pinned_delta_rel {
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
        return Ok(StackedGraph::new(base, delta, overlay)?);
    }

    let manifest_path = pano_dir.join(CURRENT_MANIFEST_FILE);
    if !manifest_path.exists() {
        return Err(ResolveError::InvalidState(format!(
            "no panograph manifest found in {}",
            pano_dir.display()
        )));
    }
    let manifest = CurrentManifest::read_from(&manifest_path)?;
    let snapshots_dir = pano_dir.join("snapshots");
    let base = CgSnapshot::open(&snapshots_dir.join(manifest.base_graph_filename()))?;
    let delta = match manifest.delta_graph_filename() {
        Some(name) => Some(DeltaGraph::open(&snapshots_dir.join(name))?),
        None => None,
    };
    Ok(StackedGraph::new(base, delta, None)?)
}

// ============================================================================
// Internal Helpers
// ============================================================================

struct DbTxGuard<'a> {
    db: &'a PanoDb,
    committed: bool,
}

impl<'a> DbTxGuard<'a> {
    fn begin(db: &'a PanoDb) -> Result<Self> {
        db.conn().execute_batch("BEGIN IMMEDIATE")?;
        Ok(Self {
            db,
            committed: false,
        })
    }

    fn commit(mut self) -> Result<()> {
        self.db.conn().execute_batch("COMMIT")?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for DbTxGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.db.conn().execute_batch("ROLLBACK");
        }
    }
}

fn normalize_packages(
    repo_root: &Path,
    mut discovered: Vec<DiscoveredPackage>,
) -> Vec<DiscoveredPackage> {
    discovered.sort_by(|a, b| a.root_path.cmp(&b.root_path));
    let mut out = Vec::with_capacity(discovered.len() + 1);

    let has_root = discovered.first().is_some_and(|p| p.root_path.is_empty());
    if !has_root {
        let root_name = repo_root
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("root")
            .to_owned();
        out.push(DiscoveredPackage {
            id: PackageId::ROOT,
            name: root_name,
            root_path: String::new(),
            ecosystem: PackageEcosystem::Generic,
            manifest_rel: String::new(),
        });
    }

    for mut pkg in discovered {
        let id = PackageId(out.len() as u32);
        pkg.id = id;
        out.push(pkg);
    }

    out
}

fn assign_package_id(packages: &[DiscoveredPackage], rel_path: &str) -> PackageId {
    let mut best_id = PackageId::ROOT;
    let mut best_len = 0usize;
    for pkg in packages {
        if pkg.root_path.is_empty() {
            continue;
        }
        if (rel_path == pkg.root_path
            || rel_path
                .strip_prefix(&pkg.root_path)
                .is_some_and(|rest| rest.starts_with('/')))
            && pkg.root_path.len() > best_len
        {
            best_len = pkg.root_path.len();
            best_id = pkg.id;
        }
    }
    best_id
}

/// One extracted file waiting for `NodeId` allocation, with the source bytes it came from.
#[derive(Clone, Copy)]
struct AllocInput<'a> {
    file_id: FileId,
    pkg_id: PackageId,
    extracted: &'a ExtractedFile,
    source: &'a [u8],
}

fn allocate_files_symbols(
    allocator: &mut NodeIdAllocator,
    files: &[AllocInput<'_>],
    anchors: &Anchors,
) -> Vec<ResolvedFileInput> {
    // Prepare flattened `BatchNodeInput` so collision resolution order is 100% deterministic.
    let mut flat_inputs: Vec<BatchNodeInput<'_>> = Vec::new();
    let mut file_ranges: Vec<(usize, usize)> = Vec::with_capacity(files.len());

    for &AllocInput { file_id: fid, extracted: ext, .. } in files {
        let start = flat_inputs.len();
        for node in &ext.nodes {
            flat_inputs.push(BatchNodeInput {
                file_path: &ext.rel_path,
                file_id: fid,
                kind: node.kind,
                qualified_name: &node.qualified_name,
                arity: u8::try_from(node.arity).unwrap_or(255),
                start_line: node.span.start_line,
            });
        }
        file_ranges.push((start, flat_inputs.len()));
    }

    let allocated = allocator.allocate_batch(&flat_inputs);
    let mut out = Vec::with_capacity(files.len());

    for (&AllocInput { file_id: fid, pkg_id, extracted: ext, .. }, (start, end)) in
        files.iter().zip(file_ranges)
    {
        let lang_code = language_to_u8(&ext.language);
        let mut local_key_map: HashMap<String, NodeId> = HashMap::with_capacity(ext.nodes.len());
        let mut dedup_by_nid: BTreeMap<NodeId, AllocatedSymbol> = BTreeMap::new();

        let default_export_name = ext.file_facts.default_export.as_deref();
        for (node, alloc) in ext.nodes.iter().zip(&allocated[start..end]) {
            local_key_map.insert(node.local_key.clone(), alloc.id);
            let mut sym = AllocatedSymbol::from_extracted(
                node,
                alloc.id,
                alloc.raw_hash128,
                fid,
                pkg_id,
                lang_code,
            );
            if default_export_name == Some(node.name.as_str())
                && !matches!(
                    node.kind,
                    NodeKind::File | NodeKind::Import | NodeKind::Export | NodeKind::Parameter
                )
            {
                sym.flags |= NODE_FLAG_DEFAULT_EXPORT;
            }
            dedup_by_nid
                .entry(alloc.id)
                .and_modify(|existing| {
                    if sym.is_exported && !existing.is_exported {
                        *existing = sym.clone();
                    } else if (sym.flags & NODE_FLAG_DEFAULT_EXPORT) != 0 {
                        existing.flags |= NODE_FLAG_DEFAULT_EXPORT;
                    }
                })
                .or_insert(sym);
        }

        let nodes: Vec<AllocatedSymbol> = dedup_by_nid.into_values().collect();
        out.push(ResolvedFileInput::from_extracted(
            fid,
            pkg_id,
            ext,
            nodes,
            local_key_map,
        ));
    }

    out.into_par_iter()
        .zip(files.par_iter())
        .map(|(resolved, input)| resolved.with_source(input.source, anchors))
        .collect()
}

/// Texts of one symbol that an index keeps in its database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolTexts {
    pub kind: NodeKind,
    pub qualified_name: String,
    pub start_line: u32,
    pub signature: Option<String>,
    pub docstring: Option<String>,
    pub decorators: Option<String>,
}

/// The texts of every symbol in one source file. The overlay of a worktree has no database, so its
/// symbols get their texts from the source again using the repository's active `ts_query` rules.
#[must_use]
pub fn symbol_texts(repo_root: &Path, rel_path: &str, source: &[u8]) -> Vec<SymbolTexts> {
    let queries =
        project_queries(repo_root).unwrap_or_else(|_| Arc::clone(TsQuerySet::builtin()));
    let Ok(file) = extract_file_with_queries(rel_path, source, &queries) else {
        return Vec::new();
    };
    file.nodes
        .into_iter()
        .map(|n| SymbolTexts {
            kind: n.kind,
            start_line: n.span.start_line,
            decorators: stored_decorators(&n.decorators),
            qualified_name: n.qualified_name,
            signature: n.signature,
            docstring: n.docstring,
        })
        .collect()
}

fn stored_decorators(list: &[String]) -> Option<String> {
    (!list.is_empty()).then(|| list.join("\0"))
}

fn symbol_to_node_row(sym: &AllocatedSymbol) -> NodeRow {
    let decorators = stored_decorators(&sym.decorators);
    NodeRow {
        nid: sym.nid,
        semantic_hash: sym.semantic_hash,
        file_id: sym.file_id,
        pkg_id: sym.pkg_id,
        kind: sym.kind,
        language: sym.lang_code,
        flags: sym.flags,
        arity: sym.arity,
        start_line: sym.start_line,
        end_line: sym.end_line,
        start_col: sym.start_col,
        end_col: sym.end_col,
        sig_hash: sym.sig_hash,
        name: sym.name.clone(),
        qualified_name: sym.qualified_name.clone(),
        docstring: sym.docstring.clone(),
        signature: sym.signature.clone(),
        decorators,
        type_params: None,
        return_type: None,
    }
}

fn persist_resolution_outputs(db: &PanoDb, res: &ResolutionOutput) -> Result<()> {
    for edge in &res.edges {
        persist_edge(db, edge)?;
    }
    for c in &res.contracts {
        db.insert_contract(c)?;
    }
    for u in &res.unresolved_refs {
        db.insert_unresolved_ref(&u.to_record())?;
    }
    Ok(())
}

fn persist_edge(db: &PanoDb, edge: &ResolvedEdge) -> Result<()> {
    let meta_id = match edge.meta.as_ref() {
        Some(meta) => Some(db.intern_edge_meta(meta)?),
        None => None,
    };
    db.upsert_edge(&EdgeRow {
        src: edge.src,
        dst: edge.dst,
        kind: edge.kind,
        callsite_line: edge.callsite_line,
        col: edge.col,
        flags: edge.flags,
        meta_id,
        confidence: edge.confidence,
    })?;
    Ok(())
}

/// Make the `Route` nodes of an unchanged file match `new_routes`. Routes that extraction itself
/// finds (Next.js, SvelteKit) stay. Returns whether anything changed.
fn replace_synthesized_routes(
    db: &PanoDb,
    file: FileId,
    extracted: &ExtractedFile,
    new_routes: &[&AllocatedSymbol],
) -> Result<bool> {
    let file_id = i64::from(file.raw());
    let kept: HashSet<&str> = extracted
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Route)
        .map(|n| n.qualified_name.as_str())
        .chain(new_routes.iter().map(|n| n.qualified_name.as_str()))
        .collect();
    let stored: HashMap<String, u32> = db
        .conn()
        .prepare_cached("SELECT qualified_name, nid FROM nodes WHERE file_id = ?1 AND kind = ?2")?
        .query_map(params![file_id, NodeKind::Route as u8], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut changed = new_routes.iter().any(|n| !stored.contains_key(&n.qualified_name));
    for (_, nid) in stored.iter().filter(|(name, _)| !kept.contains(name.as_str())) {
        db.conn().prepare_cached("DELETE FROM nodes WHERE nid = ?1")?.execute(params![nid])?;
        changed = true;
    }
    for sym in new_routes {
        db.upsert_node(&symbol_to_node_row(sym))?;
    }
    if changed {
        db.conn()
            .prepare_cached(
                "UPDATE files SET node_count = (SELECT COUNT(*) FROM nodes WHERE file_id = ?1)
                 WHERE file_id = ?1",
            )?
            .execute(params![file_id])?;
    }
    Ok(changed)
}

/// Safety cap in UTF-8 bytes for `file_content_fts.body_tokens` so normal source files index
/// 100% of their function bodies while pathological multi-MB minified blobs stay bounded.
const MAX_FTS_BODY_BYTES: usize = 512 * 1024;

type NodeBm25Row = (NodeKind, String, Option<String>, Option<String>);

fn node_bm25_rows(db: &PanoDb, file: FileId) -> Result<Vec<NodeBm25Row>> {
    let rows = db
        .conn()
        .prepare_cached(
            "SELECT kind, name, signature, docstring FROM nodes WHERE file_id = ?1 ORDER BY nid",
        )?
        .query_map(params![i64::from(file.raw())], |r| {
            let kind = NodeKind::from_u8(r.get::<_, u8>(0)?).unwrap_or(NodeKind::Variable);
            Ok((kind, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Count tokens after splitting on `/`, `.`, `_`, `-`, punctuation, whitespace, and camelCase
/// boundaries (used for `file_bm25_stats` field lengths).
pub(crate) fn count_split_tokens(text: &str) -> u32 {
    let mut count = 0u32;
    for raw_seg in text.split(|c: char| !c.is_alphanumeric()) {
        if raw_seg.is_empty() {
            continue;
        }
        let chars: Vec<char> = raw_seg.chars().collect();
        let mut sub_count = 0u32;
        let mut i = 0usize;
        while i < chars.len() {
            sub_count = sub_count.saturating_add(1);
            let mut j = i + 1;
            while j < chars.len() {
                let prev = chars[j - 1];
                let cur = chars[j];
                let next_is_lower = chars.get(j + 1).is_some_and(|c| c.is_lowercase());
                let boundary = (prev.is_lowercase() && cur.is_uppercase())
                    || (prev.is_uppercase() && cur.is_uppercase() && next_is_lower)
                    || (prev.is_ascii_digit() != cur.is_ascii_digit());
                if boundary {
                    break;
                }
                j += 1;
            }
            i = j;
        }
        count = count.saturating_add(sub_count);
    }
    count
}

fn count_body_tokens(text: &str) -> u32 {
    let mut count = 0u32;
    let mut in_tok = false;
    for c in text.chars() {
        if c.is_alphanumeric() {
            if !in_tok {
                count = count.saturating_add(1);
                in_tok = true;
            }
        } else {
            in_tok = false;
        }
    }
    count
}

/// Classify a repository file into `file_bm25_stats.file_kind`:
/// `0=Code`, `1=Test`, `2=Other`, `3=Config`, `4=Doc`, `5=Generated`.
pub(crate) fn classify_file_kind(rel_path: &str, is_test: bool, source_text: &str) -> u8 {
    let lower = rel_path.to_ascii_lowercase();
    let basename = lower.rsplit('/').next().unwrap_or(lower.as_str());
    let header_preview = truncate_utf8_bytes(source_text, 512);
    let is_generated = lower.contains(".generated.")
        || lower.contains(".gen.")
        || lower.ends_with("_pb2.py")
        || lower.ends_with(".pb.go")
        || lower.starts_with("dist/")
        || lower.contains("/dist/")
        || lower.starts_with("build/")
        || lower.contains("/build/")
        || header_preview.contains("@generated");
    if is_generated {
        return 5;
    }
    if is_test || is_test_rel_path(rel_path) {
        return 1;
    }
    let ext = Path::new(basename)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    let is_config = matches!(ext, "toml" | "yaml" | "yml" | "json" | "ini" | "env" | "lock")
        || basename == ".env"
        || basename.starts_with(".env.")
        || basename.ends_with(".env")
        || basename == "makefile"
        || basename == "dockerfile"
        || basename.starts_with("dockerfile.");
    if is_config {
        return 3;
    }
    if matches!(ext, "md" | "mdx" | "rst" | "txt") {
        return 4;
    }
    if is_supported_path(rel_path) {
        return 0;
    }
    2
}

fn redact_fts_body_if_needed<'a>(rel_path: &str, source_text: &'a str) -> std::borrow::Cow<'a, str> {
    use std::borrow::Cow;
    let base = rel_path
        .rsplit('/')
        .next()
        .unwrap_or(rel_path)
        .to_ascii_lowercase();
    if base == ".env" || base.starts_with(".env.") || base.ends_with(".env") {
        return Cow::Borrowed("");
    }
    let is_shell = base.ends_with(".sh") || base.ends_with(".bash") || base.ends_with(".zsh");
    let is_toml = base.ends_with(".toml");
    if !is_shell && !is_toml {
        return Cow::Borrowed(source_text);
    }
    let mut out = String::with_capacity(source_text.len());
    let mut in_env_section = false;
    for line in source_text.lines() {
        let trimmed = line.trim();
        if is_toml {
            if let Some(sec) = trimmed
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .map(|s| s.trim_matches(['[', ']', ' ']))
            {
                in_env_section = sec.eq_ignore_ascii_case("env");
                out.push_str(line);
                out.push('\n');
                continue;
            }
            if let Some((lhs, _)) = line.split_once('=') {
                let upper = lhs.to_ascii_uppercase();
                let is_secret = in_env_section
                    || [
                        "TOKEN",
                        "SECRET",
                        "PASSWORD",
                        "PASSWD",
                        "PASS",
                        "AUTH",
                        "CREDENTIAL",
                        "PRIVATE",
                        "KEY",
                    ]
                    .iter()
                    .any(|n| upper.contains(n));
                if is_secret {
                    out.push_str(lhs);
                    out.push('=');
                    out.push('\n');
                    continue;
                }
            }
        } else if is_shell
            && (trimmed.starts_with("export ") || trimmed.starts_with("readonly "))
            && let Some((lhs, _)) = line.split_once('=')
        {
            out.push_str(lhs);
            out.push('=');
            out.push('\n');
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    Cow::Owned(out)
}

fn insert_file_fts_and_bm25_stats<'n>(
    db: &PanoDb,
    file: FileId,
    rel_path: &str,
    is_test: bool,
    facts: &FileFacts,
    syms: impl Iterator<Item = (NodeKind, &'n str, Option<&'n str>, Option<&'n str>)>,
    source_bytes: &[u8],
) -> Result<()> {
    validate_repo_rel_path(rel_path)?;
    let imports = facts
        .imports
        .iter()
        .map(|i| i.module_path.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let mut names_buf: Vec<&'n str> = Vec::new();
    let mut len_symbol = 0u32;
    let mut len_sigdoc = 0u32;
    for (kind, name, sig, doc) in syms {
        names_buf.push(name);
        if kind != NodeKind::File && !name.is_empty() {
            let split = count_split_tokens(name);
            let sym_tokens = if split > 1 {
                1u32.saturating_add(split)
            } else {
                split.max(1)
            };
            len_symbol = len_symbol.saturating_add(sym_tokens);
        }
        if let Some(s) = sig {
            len_sigdoc = len_sigdoc.saturating_add(count_split_tokens(s));
        }
        if let Some(d) = doc {
            len_sigdoc = len_sigdoc.saturating_add(count_split_tokens(d));
        }
    }
    let split_names = names_buf.join(" ");
    let literals = facts
        .literals
        .iter()
        .map(|l| l.value.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let source_text = std::str::from_utf8(source_bytes).unwrap_or("");
    let safe_text = redact_fts_body_if_needed(rel_path, source_text);
    let body_tokens = truncate_utf8_bytes(&safe_text, MAX_FTS_BODY_BYTES);
    db.insert_file_content_fts_with_id(
        file,
        rel_path,
        &imports,
        &split_names,
        body_tokens,
        &literals,
    )?;
    let stats = FileBm25Stats {
        file_id: file,
        len_path: count_split_tokens(rel_path),
        len_symbol,
        len_sigdoc,
        len_content: count_body_tokens(body_tokens),
        file_kind: classify_file_kind(rel_path, is_test, source_text),
    };
    db.upsert_file_bm25_stats(&stats)?;
    Ok(())
}

fn load_interface_hashes_subset(
    db: &PanoDb,
    fids: &[FileId],
) -> Result<HashMap<FileId, FileInterfaceHash>> {
    let mut out = HashMap::with_capacity(fids.len());
    let Some(raw) = db.get_metadata(META_INTERFACE_HASHES)? else {
        return Ok(out);
    };
    for &fid in fids {
        let needle = format!("\"{}\":\"", fid.raw());
        if let Some(pos) = raw.find(&needle) {
            let start = pos + needle.len();
            if let Some(hex_slice) = raw.get(start..start + 64)
                && let Some(bytes) = hex_decode(hex_slice)
                && bytes.len() == 32
            {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                out.insert(fid, arr);
            }
        }
    }
    Ok(out)
}

fn load_interface_hashes(db: &PanoDb) -> Result<HashMap<FileId, FileInterfaceHash>> {
    let mut out = HashMap::new();
    let Some(raw) = db.get_metadata(META_INTERFACE_HASHES)? else {
        return Ok(out);
    };
    let parsed: BTreeMap<u32, String> = serde_json::from_str(&raw)?;
    for (fid, hex_str) in parsed {
        if let Some(bytes) = hex_decode(&hex_str)
            && bytes.len() == 32
        {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            out.insert(FileId(fid), arr);
        }
    }
    Ok(out)
}

fn load_delta_touched_files(db: &PanoDb) -> Result<BTreeSet<FileId>> {
    let mut out = BTreeSet::new();
    let Some(raw) = db.get_metadata(META_DELTA_TOUCHED_FILES)? else {
        return Ok(out);
    };
    let parsed: Vec<u32> = serde_json::from_str(&raw)?;
    for fid in parsed {
        out.insert(FileId(fid));
    }
    Ok(out)
}

type AllocatorSeedState = (HashSet<u32>, HashMap<[u8; 16], NodeId>);

/// O(dirty) allocator seeding for the Salsa early-cutoff path:
/// loads `nid_collisions` (typically 0 rows) and probes mmap `base_snap` + `prior_delta` ONLY
/// for candidate IDs of the edited file(s)'s symbols — zero full `nodes` table scan!
fn load_allocator_state_fast(
    db: &PanoDb,
    base_snap: &CgSnapshot,
    prior_delta: Option<&DeltaGraph>,
    alloc_inputs: &[AllocInput<'_>],
    excluded_fids: &HashSet<FileId>,
) -> Result<AllocatorSeedState> {
    let mut collisions = HashMap::new();
    {
        let mut stmt = db.conn().prepare_cached(
            "SELECT c.raw_hash128, c.nid, n.file_id FROM nid_collisions c JOIN nodes n ON c.nid = n.nid",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                NodeId(r.get::<_, u32>(1)?),
                FileId(r.get::<_, u32>(2)?),
            ))
        })?;
        for row in rows {
            let (raw, nid, fid) = row?;
            if !excluded_fids.contains(&fid) && raw.len() == 16 {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(&raw);
                collisions.insert(arr, nid);
            }
        }
    }

    let delta_added_by_nid: HashMap<NodeId, FileId> = prior_delta
        .map(|d| d.added_nodes.iter().map(|(&nid, n)| (nid, n.file_id)).collect())
        .unwrap_or_default();

    let is_occupied_by_untouched = |cand_raw: u32| -> bool {
        let nid = NodeId(cand_raw);
        if let Some(&fid) = delta_added_by_nid.get(&nid) {
            return !excluded_fids.contains(&fid);
        }
        if let Some(d) = prior_delta
            && d.tombstone_nids.contains(nid.raw())
        {
            return false;
        }
        base_snap
            .get_node(nid)
            .is_some_and(|n| !excluded_fids.contains(&n.file_id))
    };

    let mut occupied = HashSet::new();
    for &AllocInput { file_id: fid, extracted, .. } in alloc_inputs {
        for node in &extracted.nodes {
            let arity = u8::try_from(node.arity).unwrap_or(255);
            let h = semantic_hash_128(fid, node.kind, &node.qualified_name, arity);
            let mut cand = candidate_node_id(&h, IdNamespace::Base).raw();
            // Only probe linearly while hitting an untouched node (typically 0 iterations!).
            while is_occupied_by_untouched(cand) {
                occupied.insert(cand);
                cand = if cand >= NodeId::BASE_MAX { 1 } else { cand + 1 };
            }
        }
    }

    Ok((occupied, collisions))
}

fn node_record_to_allocated_symbol(
    rec: &NodeRecord,
    parent_nid: Option<NodeId>,
) -> AllocatedSymbol {
    AllocatedSymbol {
        nid: rec.nid,
        semantic_hash: [0u8; 16],
        file_id: rec.file_id,
        pkg_id: rec.pkg_id,
        lang_code: rec.lang,
        flags: rec.flags,
        arity: rec.arity,
        sig_hash: 0,
        local_key: rec.nid.raw().to_string(),
        kind: rec.kind,
        name: rec.name.clone(),
        qualified_name: rec.qualified_name.clone(),
        signature: None,
        docstring: None,
        start_line: rec.start_line,
        end_line: rec.end_line,
        start_col: 0,
        end_col: 0,
        is_exported: (rec.flags & NODE_FLAG_EXPORTED) != 0,
        is_test: (rec.flags & NODE_FLAG_TEST) != 0,
        parent_key: parent_nid.map(|p| p.raw().to_string()),
        decorators: Vec::new(),
    }
}

/// True O(dirty) snapshot slicer: builds a minimal `Vec<ResolvedFileInput>` + targeted
/// `Vec<EmittedContract>` containing ONLY the untouched files, symbols, supertypes, members,
/// and peer contracts reachable from `dirty_files`, reading directly from mmap `base_snap`
/// (`FST_EXACT` + CSR) and indexed SQLite seeks — zero full-repo SQLite table scans!
#[allow(clippy::too_many_arguments)]
fn load_snapshot_slice_for_dirty_files(
    repo_root: &Path,
    db: &PanoDb,
    base_snap: &CgSnapshot,
    prior_delta: Option<&DeltaGraph>,
    packages: &[DiscoveredPackage],
    tracked_meta: &HashMap<FileId, (&str, PackageId, u8)>,
    dirty_files: &[ResolvedFileInput],
    excluded_fids: &HashSet<FileId>,
    context: &HashSet<FileId>,
    extra_deps: &[String],
    active_packs: &[String],
) -> Result<(Vec<ResolvedFileInput>, Vec<EmittedContract>, StoredContractNodes)> {
    let path_index = PathOnlyIndex::build(
        repo_root,
        packages,
        tracked_meta
            .iter()
            .filter(|(fid, _)| !excluded_fids.contains(fid))
            .map(|(&fid, &(path, _, _))| (fid, path))
            .chain(dirty_files.iter().map(|f| (f.file_id, f.rel_path.as_str()))),
    );

    let delta_added_by_nid: HashMap<NodeId, &NodeRecord> = prior_delta
        .map(|d| d.added_nodes.iter().map(|(&nid, n)| (nid, n)).collect())
        .unwrap_or_default();

    let is_live_untouched = |nid: NodeId, fid: FileId| -> bool {
        if excluded_fids.contains(&fid) {
            return false;
        }
        if let Some(d) = prior_delta
            && d.tombstone_nids.contains(nid.raw())
        {
            return false;
        }
        true
    };

    let get_live_node = |nid: NodeId| -> Option<NodeRecord> {
        if let Some(&drec) = delta_added_by_nid.get(&nid) {
            return is_live_untouched(nid, drec.file_id).then(|| drec.clone());
        }
        if let Some(d) = prior_delta
            && d.tombstone_nids.contains(nid.raw())
        {
            return None;
        }
        let rec = base_snap.get_node(nid)?;
        is_live_untouched(nid, rec.file_id).then_some(rec)
    };

    let forward_neighbors_live = |nid: NodeId| -> Vec<(NodeId, EdgeKind, u32)> {
        let mut out = Vec::new();
        let replaced = prior_delta.is_some_and(|d| {
            d.tombstone_nids.contains(nid.raw()) || d.replaced_source_nids.contains(nid.raw())
        });
        if !replaced {
            for e in base_snap.forward_neighbors(nid) {
                if prior_delta.is_none_or(|d| !d.tombstone_nids.contains(e.peer.raw())) {
                    out.push((e.peer, e.kind, e.callsite_line));
                }
            }
        }
        if let Some(d) = prior_delta
            && let Some(edges) = d.fwd_edges.get(&nid)
        {
            for e in edges {
                if !d.tombstone_nids.contains(e.peer.raw()) {
                    out.push((e.peer, e.kind, e.callsite_line));
                }
            }
        }
        out
    };

    let reverse_contains_parent = |nid: NodeId| -> Option<NodeId> {
        if let Some(d) = prior_delta
            && let Some(edges) = d.rev_edges.get(&nid)
        {
            for e in edges {
                if e.kind == EdgeKind::Contains && !d.tombstone_nids.contains(e.peer.raw()) {
                    return Some(e.peer);
                }
            }
        }
        for e in base_snap.reverse_neighbors(nid) {
            if e.kind == EdgeKind::Contains
                && prior_delta.is_none_or(|d| {
                    !d.tombstone_nids.contains(e.peer.raw())
                        && !d.replaced_source_nids.contains(e.peer.raw())
                })
            {
                return Some(e.peer);
            }
        }
        None
    };

    // 1. Discover directly imported `FileId`s from `dirty_files` via O(1) `PathOnlyIndex`.
    // For Python, also load the `__init__.py` files that run first.
    // For Go multi-file package directory imports (`targets.len() > 8`), load ONLY the single
    // canonical package anchor file node here and let Step 3 (`lookup_exact`) materialize the
    // specific called symbols (avoids loading 190 sibling `.go` files on a 1-file Go edit!).
    let dirty_paths: HashMap<FileId, &str> =
        dirty_files.iter().map(|f| (f.file_id, f.rel_path.as_str())).collect();
    let mut imported_fids: HashSet<FileId> = HashSet::new();
    let mut barrel_queue: VecDeque<(FileId, usize)> = VecDeque::new();
    let mut enqueue_import_targets = |caller_lang: &str, caller_fid: FileId, targets: Vec<FileId>| {
        if caller_lang == "go" && targets.len() > 8 {
            if let Some(anchor) = crate::passes::pick_go_package_anchor(
                &targets,
                caller_fid,
                |fid| tracked_meta.get(&fid).map(|&(p, _, _)| p),
            ) && !excluded_fids.contains(&anchor)
                && imported_fids.insert(anchor)
            {
                barrel_queue.push_back((anchor, 0));
            }
            return;
        }
        if caller_lang == "python" {
            // A target can be new in this sync, and then only `dirty_files` has its path.
            let path_of = |f| {
                dirty_paths.get(f).copied().or_else(|| tracked_meta.get(f).map(|&(p, _, _)| p))
            };
            for path in targets.iter().filter_map(path_of) {
                for fid in package_inits(path).filter_map(|p| path_index.file_by_path.get(&p)) {
                    if !excluded_fids.contains(fid) && imported_fids.insert(*fid) {
                        barrel_queue.push_back((*fid, MAX_REEXPORT_DEPTH));
                    }
                }
            }
        }
        for tfid in targets {
            // An `__init__.py` that is also imported itself passes its re-exports on.
            if !excluded_fids.contains(&tfid)
                && (imported_fids.insert(tfid)
                    || barrel_queue.iter().any(|&(f, d)| f == tfid && d == MAX_REEXPORT_DEPTH))
            {
                barrel_queue.push_front((tfid, 0));
            }
        }
    };
    for file in dirty_files {
        for imp in &file.file_facts.imports {
            if let Some(targets) = path_index.resolve_specifier(
                &file.rel_path,
                &file.language,
                file.pkg_id,
                &imp.module_path,
            ) {
                enqueue_import_targets(&file.language, file.file_id, targets);
            }
        }
        for b in &file.file_facts.import_bindings {
            if let Some(targets) = path_index.resolve_specifier(
                &file.rel_path,
                &file.language,
                file.pkg_id,
                &b.module,
            ) {
                enqueue_import_targets(&file.language, file.file_id, targets);
            }
            if file.language == "python"
                && let Some(orig) = b.exported.as_deref().filter(|n| *n != "*")
                && let Some(targets) = path_index.resolve_specifier(
                    &file.rel_path,
                    &file.language,
                    file.pkg_id,
                    &format!("{}.{orig}", b.module),
                )
            {
                enqueue_import_targets(&file.language, file.file_id, targets);
            }
        }
        for rx in &file.file_facts.reexports {
            if let Some(mod_path) = rx.module.as_deref()
                && let Some(targets) = path_index.resolve_specifier(
                    &file.rel_path,
                    &file.language,
                    file.pkg_id,
                    mod_path,
                )
            {
                enqueue_import_targets(&file.language, file.file_id, targets);
            }
        }
        for eref in &file.refs {
            if eref.edge_kind != EdgeKind::Imports {
                continue;
            }
            if let Some(targets) = path_index.resolve_specifier(
                &file.rel_path,
                &file.language,
                file.pkg_id,
                &eref.target_name,
            ) {
                enqueue_import_targets(&file.language, file.file_id, targets);
            } else if let Some((mod_prefix, _)) = split_last_path_symbol(&eref.target_name)
                && let Some(targets) = path_index.resolve_specifier(
                    &file.rel_path,
                    &file.language,
                    file.pkg_id,
                    mod_prefix,
                )
            {
                enqueue_import_targets(&file.language, file.file_id, targets);
            }
        }
        // Pytest discovers ancestor `conftest.py` fixtures by directory without explicit imports.
        if file.language == "python" {
            for (&cand_fid, &(cand_path, _, cand_lang)) in tracked_meta {
                if cand_fid == file.file_id
                    || excluded_fids.contains(&cand_fid)
                    || language_name(cand_lang) != "python"
                {
                    continue;
                }
                let is_conftest = cand_path == "conftest.py" || cand_path.ends_with("/conftest.py");
                if !is_conftest {
                    continue;
                }
                let dir = cand_path
                    .rsplit_once('/')
                    .map_or("", |(d, _)| d);
                if dir.is_empty() || file.rel_path.starts_with(&format!("{dir}/")) {
                    enqueue_import_targets("python", file.file_id, vec![cand_fid]);
                }
            }
        }
    }

    // 2. Chase barrel re-export chains (<= MAX_REEXPORT_DEPTH) directly from persisted
    // `file_surfaces` (zero disk re-reads, zero regex re-parsing) and load nodes via indexed
    // `WHERE file_id = ?1`.
    let mut materialized_nodes: HashMap<NodeId, (NodeRecord, Option<NodeId>)> = HashMap::new();
    let mut extra_refs_by_file: HashMap<FileId, Vec<ExtractedRef>> = HashMap::new();
    let mut loaded_surfaces: HashMap<FileId, PersistedFileSurface> = HashMap::new();

    {
        let mut file_nodes_stmt = db.conn().prepare_cached(
            "SELECT nid, file_id, pkg_id, kind, language, flags, arity, start_line, end_line, name, qualified_name
             FROM nodes WHERE file_id = ?1",
        )?;
        let mut loaded_full_files: HashSet<FileId> = HashSet::new();
        while let Some((fid, depth)) = barrel_queue.pop_front() {
            if !loaded_full_files.insert(fid) {
                continue;
            }
            let mut file_node_nid: Option<NodeId> = None;
            let rows = file_nodes_stmt.query_map(params![i64::from(fid.raw())], |r| {
                Ok(NodeRecord {
                    nid: NodeId(r.get::<_, u32>(0)?),
                    file_id: FileId(r.get::<_, u32>(1)?),
                    pkg_id: PackageId(r.get::<_, u32>(2)?),
                    kind: NodeKind::from_u8(r.get::<_, u8>(3)?).unwrap_or(NodeKind::Function),
                    lang: r.get::<_, u8>(4)?,
                    flags: r.get::<_, u32>(5)?,
                    arity: r.get::<_, u8>(6)?,
                    start_line: r.get::<_, u32>(7)?,
                    end_line: r.get::<_, u32>(8)?,
                    name: r.get::<_, String>(9)?,
                    qualified_name: r.get::<_, String>(10)?,
                })
            })?;
            for row in rows {
                let rec = row?;
                if rec.kind == NodeKind::File {
                    file_node_nid = Some(rec.nid);
                }
                let parent = if rec.kind == NodeKind::File {
                    None
                } else {
                    reverse_contains_parent(rec.nid)
                };
                materialized_nodes.insert(rec.nid, (rec, parent));
            }

            // If this imported file is a barrel file (`index.ts`, `lib.rs`, `__init__.py`),
            // has explicit `EdgeKind::Exports` edges (e.g. `export *` / `export { a as b } from`
            // / Python `from api.one import *`), or is a JS/TS re-exporter, preserve its
            // re-export targets and hydrate its JS/TS module surface even when a target file is
            // in `excluded_fids`.
            if depth < MAX_REEXPORT_DEPTH
                && let Some(&(rel_path, pkg_id, lang_code)) = tracked_meta.get(&fid)
                && let Some(fnid) = file_node_nid
            {
                let is_barrel = is_barrel_file(rel_path);
                let mut has_exports_edge = false;
                for (peer, kind, line) in forward_neighbors_live(fnid) {
                    if kind == EdgeKind::Exports {
                        has_exports_edge = true;
                    }
                    if ((is_barrel && kind == EdgeKind::Imports) || kind == EdgeKind::Exports)
                        && let Some(target_fid) = delta_added_by_nid
                            .get(&peer)
                            .map(|r| r.file_id)
                            .or_else(|| base_snap.get_node(peer).map(|r| r.file_id))
                        && target_fid != fid
                        && let Some(target_path) = dirty_paths
                            .get(&target_fid)
                            .copied()
                            .or_else(|| tracked_meta.get(&target_fid).map(|&(p, _, _)| p))
                    {
                        extra_refs_by_file.entry(fid).or_default().push(ExtractedRef {
                            from_key: fnid.raw().to_string(),
                            target_name: target_path.to_owned(),
                            receiver: None,
                            edge_kind: EdgeKind::Exports,
                            line,
                            col: 0,
                            flags: EdgeFlags::NONE,
                        });
                        if !excluded_fids.contains(&target_fid)
                            && imported_fids.insert(target_fid)
                        {
                            barrel_queue.push_back((target_fid, depth + 1));
                        }
                    }
                }
                let lang_str = language_name(lang_code);
                if (is_js_ts_family(lang_code) && (is_barrel || has_exports_edge || depth == 0)
                    || lang_str == "python")
                    && let Ok(mut raw_map) = db.load_file_surfaces(&[fid])
                    && let Some(blob) = raw_map.remove(&fid)
                    && let Some(surface) = decode_surface(&blob)
                {
                    let ff = &surface.file_facts;
                    if is_js_ts_family(lang_code) {
                        for rx in &ff.reexports {
                            if let Some(mod_path) = rx.module.as_deref()
                                && let Some(targets) =
                                    path_index.resolve_specifier(rel_path, lang_str, pkg_id, mod_path)
                            {
                                for tfid in targets {
                                    if tfid != fid
                                        && !excluded_fids.contains(&tfid)
                                        && imported_fids.insert(tfid)
                                    {
                                        barrel_queue.push_back((tfid, depth + 1));
                                    }
                                }
                            }
                        }
                        for b in &ff.import_bindings {
                            let reexported_locally = ff.default_export.as_deref()
                                == Some(b.local.as_str())
                                || ff
                                    .reexports
                                    .iter()
                                    .any(|rx| rx.module.is_none() && rx.imported == b.local);
                            if reexported_locally
                                && let Some(targets) =
                                    path_index.resolve_specifier(rel_path, lang_str, pkg_id, &b.module)
                            {
                                for tfid in targets {
                                    if tfid != fid
                                        && !excluded_fids.contains(&tfid)
                                        && imported_fids.insert(tfid)
                                    {
                                        barrel_queue.push_back((tfid, depth + 1));
                                    }
                                }
                            }
                        }
                    } else if lang_str == "python" {
                        for b in &ff.import_bindings {
                            if let Some(targets) =
                                path_index.resolve_specifier(rel_path, lang_str, pkg_id, &b.module)
                            {
                                for tfid in targets {
                                    if tfid != fid
                                        && !excluded_fids.contains(&tfid)
                                        && imported_fids.insert(tfid)
                                    {
                                        barrel_queue.push_back((tfid, depth + 1));
                                    }
                                }
                            }
                            if let Some(orig) = b.exported.as_deref().filter(|n| *n != "*")
                                && let Some(targets) = path_index.resolve_specifier(
                                    rel_path,
                                    lang_str,
                                    pkg_id,
                                    &format!("{}.{orig}", b.module),
                                )
                            {
                                for tfid in targets {
                                    if tfid != fid
                                        && !excluded_fids.contains(&tfid)
                                        && imported_fids.insert(tfid)
                                    {
                                        barrel_queue.push_back((tfid, depth + 1));
                                    }
                                }
                            }
                        }
                    }
                    loaded_surfaces.insert(fid, surface);
                }
            }
        }
    }

    // 3. Collect identifier names referenced by `dirty_files` and query mmap `base_snap.lookup_exact`!
    // Separate type/receiver names (which need Pass 2 hierarchy + member expansion) from plain
    // call/ref names (so high-fanout common names like `main`, `get`, `run` don't pull 200 files
    // into Pass 2 type traversal when they are guaranteed Pass 5 ambiguous).
    let dirty_pkgs: HashSet<PackageId> = dirty_files.iter().map(|f| f.pkg_id).collect();
    let mut type_query_names: HashSet<String> = HashSet::new();
    let mut plain_query_names: HashSet<String> = HashSet::new();
    // Names of receivers and their types: evidence that Pass 3/5 accept for a common
    // method name, so such owners must survive the high-fanout cut below.
    let mut receiver_names: HashSet<String> = HashSet::new();
    for file in dirty_files {
        for name in file.source.synth.iter().flat_map(|f| [&f.receiver, &f.target, &f.key]) {
            type_query_names.extend(name.split('.').map(str::to_owned));
        }
        let hints = extract_file_receiver_type_hints(file);
        for ty in hints.scoped.values().chain(hints.file_wide.values()) {
            type_query_names.insert(ty.clone());
            receiver_names.insert(ty.clone());
        }
        for sym in &file.nodes {
            if sym.kind == NodeKind::Method {
                plain_query_names.insert(sym.name.clone());
                if let Some(owner) = owner_name_from_qname(&sym.qualified_name, &sym.name) {
                    type_query_names.insert(owner.to_owned());
                    receiver_names.insert(owner.to_owned());
                }
            }
        }
        for read in &file.file_facts.value_reads {
            plain_query_names.insert(read.name.clone());
            let exported = exported_name(&file.file_facts.import_bindings, &read.name);
            plain_query_names.insert(exported.to_owned());
        }
        for eref in &file.refs {
            if eref.edge_kind == EdgeKind::Imports || is_hard_negative_ref(eref, &file.language) {
                continue;
            }
            let is_type_edge = matches!(
                eref.edge_kind,
                EdgeKind::Extends
                    | EdgeKind::Implements
                    | EdgeKind::Instantiates
                    | EdgeKind::TypeOf
                    | EdgeKind::Returns
            );
            if is_type_edge {
                type_query_names.insert(eref.target_name.clone());
            } else {
                plain_query_names.insert(eref.target_name.clone());
            }
            if let Some((_, tail)) = split_last_path_symbol(&eref.target_name) {
                plain_query_names.insert(tail.to_owned());
            }
            if let Some(recv) = eref.receiver.as_deref() {
                type_query_names.insert(recv.to_owned());
                if let Some(ctor_ty) = crate::passes::extract_inline_ctor_type_name(recv) {
                    type_query_names.insert(ctor_ty.to_owned());
                    receiver_names.insert(ctor_ty.to_owned());
                    if let Some(ctail) = ctor_ty.rsplit(['.', ':']).next()
                        && !ctail.is_empty()
                    {
                        type_query_names.insert(ctail.to_owned());
                        receiver_names.insert(ctail.to_owned());
                    }
                }
                let clean = recv
                    .strip_prefix("this.")
                    .or_else(|| recv.strip_prefix("self."))
                    .unwrap_or(recv);
                type_query_names.insert(clean.to_owned());
                if let Some(head) = clean.split(['.', ':']).next() {
                    type_query_names.insert(head.to_owned());
                }
                if let Some(tail) = receiver_tail(recv) {
                    type_query_names.insert(tail.to_owned());
                    receiver_names.insert(tail.to_owned());
                }
            }
        }
    }

    let mut type_seeds: Vec<NodeId> = Vec::new();
    for name in &type_query_names {
        let hits = base_snap.lookup_exact(name);
        for nid in hits {
            if materialized_nodes.contains_key(&nid) {
                type_seeds.push(nid);
                continue;
            }
            if let Some(rec) = get_live_node(nid) {
                let parent = if rec.kind == NodeKind::File {
                    None
                } else {
                    reverse_contains_parent(nid)
                };
                if is_type_node_kind(rec.kind) {
                    type_seeds.push(nid);
                } else if let Some(pnid) = parent {
                    type_seeds.push(pnid);
                }
                materialized_nodes.insert(nid, (rec, parent));
            }
        }
    }

    for name in &plain_query_names {
        if type_query_names.contains(name) {
            continue;
        }
        let mut hits = base_snap.lookup_exact(name);
        hits.sort_unstable();
        let high_fanout = hits.len() > 32;
        // Hits kept per class of candidates that Pass 5 filters alike.
        let mut kept = HashMap::new();
        for nid in hits {
            if materialized_nodes.contains_key(&nid) {
                continue;
            }
            let Some(rec) = get_live_node(nid) else {
                continue;
            };
            if high_fanout {
                // Keep all same-package hits (for exact Pass 3 resolution), all hits that a
                // receiver names, and the first few of every class that Pass 5 tells apart:
                // dropping a whole class would make an ambiguous name look unique.
                let path = tracked_meta.get(&rec.file_id).map(|&(p, _, _)| p);
                let owner = owner_name_from_qname(&rec.qualified_name, &rec.name);
                let is_named_receiver = owner.is_some_and(|o| {
                    type_query_names.contains(o)
                        || plain_query_names.contains(o)
                        || receiver_names.iter().any(|r| names_type(r, o) || may_name_type(r, o))
                }) || path.is_some_and(|p| {
                        path_container_names(p).any(|c| receiver_names.contains(c))
                    });
                if !dirty_pkgs.contains(&rec.pkg_id) && !is_named_receiver {
                    let class = (
                        rec.pkg_id,
                        owner.is_some(),
                        rec.name == *name,
                        rec.lang,
                        rec.kind,
                        rec.flags & NODE_FLAG_EXPORTED != 0,
                        rec.flags & NODE_FLAG_TEST != 0 || path.is_some_and(is_test_rel_path),
                    );
                    let n = kept.entry(class).or_insert(0_usize);
                    if *n >= MAX_HITS_PER_CLASS {
                        continue;
                    }
                    *n += 1;
                }
            }
            let parent = if rec.kind == NodeKind::File {
                None
            } else {
                reverse_contains_parent(nid)
            };
            materialized_nodes.insert(nid, (rec, parent));
        }
    }

    if let Some(d) = prior_delta {
        let lower_queries: HashSet<String> = type_query_names
            .iter()
            .chain(plain_query_names.iter())
            .map(|q| q.to_ascii_lowercase())
            .collect();
        for rec in d.added_nodes.values() {
            if !excluded_fids.contains(&rec.file_id)
                && !materialized_nodes.contains_key(&rec.nid)
                && lower_queries.contains(&rec.name.to_ascii_lowercase())
            {
                let parent = if rec.kind == NodeKind::File {
                    None
                } else {
                    reverse_contains_parent(rec.nid)
                };
                if is_type_node_kind(rec.kind) {
                    type_seeds.push(rec.nid);
                }
                materialized_nodes.insert(rec.nid, (rec.clone(), parent));
            }
        }
    }

    // 4. Materialize supertypes (BFS <= 4 hops) and direct `Contains` members ONLY for imported
    // types and type/receiver seeds (never fanning out across unrelated Pass 5 flood hits!).
    // Also follow `Instantiates`/`TypeOf` edges from imported variables/constants (`export const
    // api = new Api()`) so cross-file singleton calls resolve inherited methods on incremental syncs.
    let mut type_queue: VecDeque<(NodeId, usize)> = VecDeque::new();
    let mut visited_types: HashSet<NodeId> = HashSet::new();
    let mut imported_var_edges: Vec<(FileId, NodeId, NodeId, EdgeKind, u32)> = Vec::new();
    for (&nid, (rec, _)) in &materialized_nodes {
        if imported_fids.contains(&rec.file_id)
            && (is_type_node_kind(rec.kind) || rec.kind == NodeKind::TypeAlias)
            && visited_types.insert(nid)
        {
            type_queue.push_back((nid, 0));
        } else if imported_fids.contains(&rec.file_id)
            && matches!(
                rec.kind,
                NodeKind::Variable | NodeKind::Constant | NodeKind::Property | NodeKind::Field
            )
        {
            for (peer, kind, line) in forward_neighbors_live(nid) {
                if matches!(kind, EdgeKind::Instantiates | EdgeKind::TypeOf) {
                    imported_var_edges.push((rec.file_id, nid, peer, kind, line));
                }
            }
        }
    }
    for (vfid, vnid, peer, kind, line) in imported_var_edges {
        if let Some(trec) = get_live_node(peer)
            && is_type_node_kind(trec.kind)
        {
            extra_refs_by_file
                .entry(vfid)
                .or_default()
                .push(ExtractedRef {
                    from_key: vnid.raw().to_string(),
                    target_name: trec.name.clone(),
                    receiver: None,
                    edge_kind: kind,
                    line,
                    col: 0,
                    flags: EdgeFlags::NONE,
                });
            materialized_nodes
                .entry(peer)
                .or_insert_with(|| (trec, reverse_contains_parent(peer)));
            if visited_types.insert(peer) {
                type_queue.push_back((peer, 0));
            }
        }
    }
    for seed in type_seeds {
        if visited_types.insert(seed) {
            type_queue.push_back((seed, 0));
        }
    }
    // Also enqueue parent types referenced by `Extends`/`Implements` inside `dirty_files`!
    while let Some((tnid, depth)) = type_queue.pop_front() {
        let Some(trec) = materialized_nodes
            .get(&tnid)
            .map(|(r, _)| r.clone())
            .or_else(|| get_live_node(tnid))
        else {
            continue;
        };
        materialized_nodes
            .entry(tnid)
            .or_insert_with(|| (trec.clone(), reverse_contains_parent(tnid)));
        if !is_type_node_kind(trec.kind) && trec.kind != NodeKind::TypeAlias {
            continue;
        }
        for (peer, kind, line) in forward_neighbors_live(tnid) {
            match kind {
                EdgeKind::Contains => {
                    if !materialized_nodes.contains_key(&peer)
                        && let Some(mrec) = get_live_node(peer)
                    {
                        materialized_nodes.insert(peer, (mrec, Some(tnid)));
                    }
                }
                EdgeKind::Extends | EdgeKind::Implements => {
                    if let Some(srec) = get_live_node(peer) {
                        extra_refs_by_file
                            .entry(trec.file_id)
                            .or_default()
                            .push(ExtractedRef {
                                from_key: tnid.raw().to_string(),
                                target_name: srec.name.clone(),
                                receiver: None,
                                edge_kind: kind,
                                line,
                                col: 0,
                                flags: EdgeFlags::NONE,
                            });
                        materialized_nodes
                            .entry(peer)
                            .or_insert_with(|| (srec, reverse_contains_parent(peer)));
                        if depth < 8 && visited_types.insert(peer) {
                            type_queue.push_back((peer, depth + 1));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // 5. Targeted Pass 4 contracts: evaluate `ContractEngine` ONLY on `dirty_files` first;
    // only query SQLite `contracts` for the contract_types actually emitted by `dirty_files`!
    let mut targeted_contracts: Vec<EmittedContract> = Vec::new();
    let mut stored_nodes = StoredContractNodes::new();
    {
        let mut deps = discover_dependencies(repo_root, packages, dirty_files, extra_deps);
        for pack in active_packs {
            deps.enable_pack(pack);
        }
        let mut engine = ContractEngine::with_defaults()?;
        let _ = engine.load_project_packs(repo_root)?;
        let dirty_facts: Vec<FileFacts> =
            dirty_files.iter().map(|f| f.file_facts.clone()).collect();
        let dirty_eval = engine.evaluate(&dirty_facts, &deps);
        if !dirty_eval.contracts.is_empty() {
            // Query exact `(contract_type, key)` via `idx_contracts_type` for exact-key contract
            // kinds (`Env`, `Topic`, `Ws`, `GraphQl`, `Temporal`, `OpenApi`, `Table`, `Migration`);
            // scan by `contract_type` only for wildcard/parameterized kinds (`Http`, `Grpc`).
            let mut wildcard_types: BTreeSet<u8> = BTreeSet::new();
            let mut exact_pairs: BTreeSet<(u8, String)> = BTreeSet::new();
            for c in &dirty_eval.contracts {
                match c.contract_type {
                    ContractKind::Http | ContractKind::Grpc => {
                        wildcard_types.insert(c.contract_type as u8);
                    }
                    ContractKind::Table => {
                        exact_pairs.insert((ContractKind::Table as u8, c.key.clone()));
                        exact_pairs.insert((ContractKind::Migration as u8, c.key.clone()));
                    }
                    ContractKind::Migration => {
                        exact_pairs.insert((ContractKind::Migration as u8, c.key.clone()));
                        exact_pairs.insert((ContractKind::Table as u8, c.key.clone()));
                    }
                    other => {
                        exact_pairs.insert((other as u8, c.key.clone()));
                    }
                }
            }

            let parse_contract_row =
                |r: &rusqlite::Row<'_>| -> rusqlite::Result<(EmittedContract, Option<NodeId>)> {
                    let fid = FileId(r.get::<_, u32>(0)?);
                    let ctype =
                        ContractKind::from_u8(r.get::<_, u8>(1)?).unwrap_or(ContractKind::Http);
                    let key: String = r.get(2)?;
                    let role =
                        ContractRole::from_u8(r.get::<_, u8>(3)?).unwrap_or(ContractRole::Producer);
                    let seq_order: Option<i64> = r.get(4)?;
                    let line: u32 = r.get(5)?;
                    let source_tag: Option<String> = r.get(6)?;
                    let meta_json: Option<String> = r.get(7)?;
                    let nid: Option<u32> = r.get(8)?;
                    let symbol_name = meta_json
                        .as_deref()
                        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
                        .and_then(|v| {
                            v.get("symbol_name")
                                .and_then(|s| s.as_str())
                                .map(str::to_owned)
                        });
                    Ok((
                        EmittedContract {
                            file_id: fid,
                            contract_type: ctype,
                            key,
                            role,
                            seq_order: seq_order.and_then(|s| u32::try_from(s).ok()),
                            line,
                            symbol_name,
                            framework_id: source_tag.unwrap_or_else(|| "persisted".to_owned()),
                        },
                        nid.map(NodeId),
                    ))
                };

            let mut peer_contract_fids: HashSet<FileId> = HashSet::new();
            let mut raw_peers: Vec<(EmittedContract, Option<NodeId>)> = Vec::new();
            if !exact_pairs.is_empty() {
                let mut estmt = db.conn().prepare_cached(
                    "SELECT file_id, contract_type, key, role, seq_order, line, source_tag, meta_json, nid
                     FROM contracts WHERE contract_type = ?1 AND key = ?2",
                )?;
                for (ct, key) in &exact_pairs {
                    let rows = estmt.query_map(params![i64::from(*ct), key], parse_contract_row)?;
                    for row in rows {
                        raw_peers.push(row?);
                    }
                }
            }
            if !wildcard_types.is_empty() {
                let mut cstmt = db.conn().prepare_cached(
                    "SELECT file_id, contract_type, key, role, seq_order, line, source_tag, meta_json, nid
                     FROM contracts WHERE contract_type = ?1",
                )?;
                for ct in wildcard_types {
                    let rows = cstmt.query_map(params![i64::from(ct)], parse_contract_row)?;
                    for row in rows {
                        raw_peers.push(row?);
                    }
                }
            }
            for (contract, opt_nid) in raw_peers {
                // The nodes of a context file are loaded already; its contracts stay as stored.
                let is_context = context.contains(&contract.file_id);
                if excluded_fids.contains(&contract.file_id) && !is_context {
                    continue;
                }
                if !is_context {
                    peer_contract_fids.insert(contract.file_id);
                }
                if let Some(cnid) = opt_nid {
                    if contract.role == ContractRole::Producer {
                        let site = (contract.file_id, contract.line, contract.key.clone());
                        stored_nodes.insert(site, cnid);
                    }
                    if let Some(rec) = get_live_node(cnid) {
                        // A class serves a route through its methods (Django views).
                        if rec.kind == NodeKind::Class && contract.role == ContractRole::Producer {
                            for (peer, kind, _) in forward_neighbors_live(cnid) {
                                if kind == EdgeKind::Contains
                                    && let Some(member) = get_live_node(peer)
                                {
                                    materialized_nodes.entry(peer).or_insert((member, Some(cnid)));
                                }
                            }
                        }
                        let parent = if rec.kind == NodeKind::File {
                            None
                        } else {
                            reverse_contains_parent(cnid)
                        };
                        materialized_nodes.entry(cnid).or_insert((rec, parent));
                    }
                }
                targeted_contracts.push(contract);
            }
            // Materialize handler symbols named by contracts in `dirty_eval` (e.g. unimported
            // Express route handlers `app.post('/a', createItem)` whose defining file is not
            // imported and has no synthesizer facts) so Pass 4 keeps `Route -> Calls -> Handler`.
            let mut contract_sym_names: HashSet<String> = HashSet::new();
            for c in dirty_eval.contracts.iter().chain(&targeted_contracts) {
                if let Some(sym_name) = c.symbol_name.as_deref() {
                    let trimmed = sym_name.trim();
                    if !trimmed.is_empty() {
                        contract_sym_names.insert(trimmed.to_owned());
                        if let Some(leaf) = trimmed.rsplit(['.', ':']).next()
                            && !leaf.is_empty()
                        {
                            contract_sym_names.insert(leaf.to_owned());
                        }
                    }
                }
            }
            for sym_name in &contract_sym_names {
                for nid in base_snap.lookup_exact(sym_name) {
                    if materialized_nodes.contains_key(&nid) {
                        continue;
                    }
                    if let Some(rec) = get_live_node(nid) {
                        if rec.kind == NodeKind::Class {
                            for (peer, kind, _) in forward_neighbors_live(nid) {
                                if kind == EdgeKind::Contains
                                    && let Some(member) = get_live_node(peer)
                                {
                                    materialized_nodes.entry(peer).or_insert((member, Some(nid)));
                                }
                            }
                        }
                        let parent = if rec.kind == NodeKind::File {
                            None
                        } else {
                            reverse_contains_parent(nid)
                        };
                        materialized_nodes.insert(nid, (rec, parent));
                    }
                }
            }
            if let Some(d) = prior_delta
                && !contract_sym_names.is_empty()
            {
                let lower_syms: HashSet<String> = contract_sym_names
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect();
                for rec in d.added_nodes.values() {
                    if !excluded_fids.contains(&rec.file_id)
                        && !materialized_nodes.contains_key(&rec.nid)
                        && lower_syms.contains(&rec.name.to_ascii_lowercase())
                    {
                        let parent = if rec.kind == NodeKind::File {
                            None
                        } else {
                            reverse_contains_parent(rec.nid)
                        };
                        materialized_nodes.insert(rec.nid, (rec.clone(), parent));
                    }
                }
            }
            // Ensure each peer contract file has its `NodeKind::File` node materialized for
            // `resolve_contract_node` fallback.
            if !peer_contract_fids.is_empty() {
                let mut fstmt = db.conn().prepare_cached(
                    "SELECT nid, file_id, pkg_id, kind, language, flags, arity, start_line, end_line, name, qualified_name
                     FROM nodes WHERE file_id = ?1 AND kind = 0 LIMIT 1",
                )?;
                for pfid in peer_contract_fids {
                    let mut rows = fstmt.query_map(params![i64::from(pfid.raw())], |r| {
                        Ok(NodeRecord {
                            nid: NodeId(r.get::<_, u32>(0)?),
                            file_id: FileId(r.get::<_, u32>(1)?),
                            pkg_id: PackageId(r.get::<_, u32>(2)?),
                            kind: NodeKind::File,
                            lang: r.get::<_, u8>(4)?,
                            flags: r.get::<_, u32>(5)?,
                            arity: r.get::<_, u8>(6)?,
                            start_line: r.get::<_, u32>(7)?,
                            end_line: r.get::<_, u32>(8)?,
                            name: r.get::<_, String>(9)?,
                            qualified_name: r.get::<_, String>(10)?,
                        })
                    })?;
                    if let Some(Ok(rec)) = rows.next() {
                        materialized_nodes.entry(rec.nid).or_insert((rec, None));
                    }
                }
            }
        }
    }

    // The gates look at what holds a symbol: a function, a type or a trait.
    let mut missing: Vec<NodeId> = materialized_nodes.values().filter_map(|(_, p)| *p).collect();
    while let Some(nid) = missing.pop() {
        if !materialized_nodes.contains_key(&nid)
            && let Some(rec) = get_live_node(nid)
        {
            let parent = reverse_contains_parent(nid);
            missing.extend(parent);
            materialized_nodes.insert(nid, (rec, parent));
        }
    }

    // 6. Group materialized untouched nodes by `FileId` into minimal `Vec<ResolvedFileInput>`.
    let mut nodes_by_file: HashMap<FileId, Vec<AllocatedSymbol>> = HashMap::new();
    for (_nid, (rec, parent)) in materialized_nodes {
        let sym = node_record_to_allocated_symbol(&rec, parent);
        nodes_by_file.entry(rec.file_id).or_default().push(sym);
    }

    // Guarantee every untouched sliced file carries its `NodeKind::File` (`kind = 0`) node so
    // `build_import_table` and `supertypes` see the exact same file anchor as `index_project`.
    let missing_file_node_fids: Vec<FileId> = nodes_by_file
        .iter()
        .filter(|(_, syms)| !syms.iter().any(|s| s.kind == NodeKind::File))
        .map(|(&fid, _)| fid)
        .collect();
    if !missing_file_node_fids.is_empty() {
        let mut fstmt = db.conn().prepare_cached(
            "SELECT nid, file_id, pkg_id, kind, language, flags, arity, start_line, end_line, name, qualified_name
             FROM nodes WHERE file_id = ?1 AND kind = 0 LIMIT 1",
        )?;
        for fid in missing_file_node_fids {
            let mut rows = fstmt.query_map(params![i64::from(fid.raw())], |r| {
                Ok(NodeRecord {
                    nid: NodeId(r.get::<_, u32>(0)?),
                    file_id: FileId(r.get::<_, u32>(1)?),
                    pkg_id: PackageId(r.get::<_, u32>(2)?),
                    kind: NodeKind::File,
                    lang: r.get::<_, u8>(4)?,
                    flags: r.get::<_, u32>(5)?,
                    arity: r.get::<_, u8>(6)?,
                    start_line: r.get::<_, u32>(7)?,
                    end_line: r.get::<_, u32>(8)?,
                    name: r.get::<_, String>(9)?,
                    qualified_name: r.get::<_, String>(10)?,
                })
            })?;
            if let Some(Ok(rec)) = rows.next() {
                nodes_by_file
                    .entry(fid)
                    .or_default()
                    .push(node_record_to_allocated_symbol(&rec, None));
            }
        }
    }

    let missing_surface_fids: Vec<FileId> = nodes_by_file
        .keys()
        .copied()
        .filter(|fid| !loaded_surfaces.contains_key(fid))
        .collect();
    if !missing_surface_fids.is_empty()
        && let Ok(raw_surfaces) = db.load_file_surfaces(&missing_surface_fids)
    {
        for (fid, blob) in raw_surfaces {
            if let Some(surface) = decode_surface(&blob) {
                loaded_surfaces.insert(fid, surface);
            }
        }
    }

    let mut out = Vec::with_capacity(nodes_by_file.len());
    for (fid, mut syms) in nodes_by_file {
        let Some(&(rel_path, pkg_id, lang_code)) = tracked_meta.get(&fid) else {
            continue;
        };
        syms.sort_by_key(|s| s.nid);
        let extra_refs = extra_refs_by_file.remove(&fid).unwrap_or_default();
        let lang_str = language_name(lang_code);
        if let Some(surface) = loaded_surfaces.remove(&fid) {
            let mut hydrated =
                surface.hydrate(fid, pkg_id, rel_path.to_owned(), lang_code, syms);
            if hydrated.file_facts.default_export.is_none() {
                hydrated.file_facts.default_export = hydrated
                    .nodes
                    .iter()
                    .find(|s| (s.flags & NODE_FLAG_DEFAULT_EXPORT) != 0)
                    .map(|s| s.name.clone());
            }
            out.push(hydrated);
        } else {
            let local_key_map: HashMap<String, NodeId> = syms
                .iter()
                .map(|s| (s.local_key.clone(), s.nid))
                .collect();
            let is_test_file = is_test_file(rel_path, &syms);
            let mut file_facts = FileFacts::new(fid, rel_path.to_owned(), lang_str);
            file_facts.default_export = syms
                .iter()
                .find(|s| (s.flags & NODE_FLAG_DEFAULT_EXPORT) != 0)
                .map(|s| s.name.clone());
            out.push(ResolvedFileInput {
                file_id: fid,
                pkg_id,
                rel_path: rel_path.to_owned(),
                language: lang_str.to_owned(),
                lang_code,
                is_test_file,
                nodes: syms,
                local_key_map,
                refs: extra_refs,
                file_facts,
                source: SourceFacts::default(),
            });
        }
    }

    Ok((out, targeted_contracts, stored_nodes))
}

/// An unchanged file that is read again because a change elsewhere can alter its edges.
struct DependentFile {
    pkg_id: PackageId,
    lang_code: u8,
    source: Vec<u8>,
    extracted: ExtractedFile,
    facts: SourceFacts,
    /// Needed as input of the synthesizers and the contract engine only; its own edges stay as
    /// they are.
    context_only: bool,
}

/// Reads and extracts unchanged files, each at most once.
struct FileReader<'a> {
    repo_root: &'a Path,
    mapper: DualRootMapper,
    queries: &'a Arc<TsQuerySet>,
    files: &'a HashMap<FileId, (&'a str, PackageId, u8)>,
    read: HashMap<FileId, (Vec<u8>, ExtractedFile)>,
}

impl<'a> FileReader<'a> {
    fn new(
        repo_root: &'a Path,
        queries: &'a Arc<TsQuerySet>,
        files: &'a HashMap<FileId, (&'a str, PackageId, u8)>,
    ) -> Self {
        Self {
            repo_root,
            mapper: DualRootMapper::single(repo_root.to_path_buf()),
            queries,
            files,
            read: HashMap::new(),
        }
    }

    fn with_mapper(
        mapper: &'a DualRootMapper,
        queries: &'a Arc<TsQuerySet>,
        files: &'a HashMap<FileId, (&'a str, PackageId, u8)>,
    ) -> Self {
        let root = mapper
            .overlay()
            .map(|(_, wt)| wt)
            .unwrap_or_else(|| mapper.base_root());
        Self {
            repo_root: root,
            mapper: mapper.clone(),
            queries,
            files,
            read: HashMap::new(),
        }
    }

    fn read(&mut self, wanted: &[FileId]) {
        let missing: Vec<(FileId, &str)> = wanted
            .iter()
            .filter(|f| !self.read.contains_key(f))
            .filter_map(|f| Some((*f, self.files.get(f)?.0)))
            .collect();
        let read: Vec<_> = missing
            .into_par_iter()
            .filter_map(|(file, rel_path)| {
                let abs = self.mapper.resolve_disk_path(rel_path)?;
                let source = fs::read(&abs).ok()?;
                let extracted = extract_file_with_queries(rel_path, &source, self.queries).ok()?;
                Some((file, (source, extracted)))
            })
            .collect();
        self.read.extend(read);
    }

    fn facts(&mut self, wanted: &[FileId]) -> Vec<FileFacts> {
        self.read(wanted);
        wanted
            .iter()
            .filter_map(|f| Some(facts_with_id(&self.read.get(f)?.1, *f)))
            .collect()
    }
}

fn facts_with_id(extracted: &ExtractedFile, file: FileId) -> FileFacts {
    FileFacts { file_id: file, ..extracted.file_facts.clone() }
}

/// `None` when the index was written by a version that did not record them.
fn load_active_packs(db: &PanoDb) -> Result<Option<Vec<String>>> {
    let raw = db.get_metadata(META_ACTIVE_PACKS)?;
    Ok(raw.map(|text| serde_json::from_str(&text)).transpose()?)
}

/// Whether the change activates a framework pack or takes away its last reason to be active.
fn framework_packs_changed(
    db: &PanoDb,
    repo_root: &Path,
    packages: &[DiscoveredPackage],
    changed: &[FileFacts],
    deleted: &[FileId],
    extra_deps: &[String],
    active: &[String],
) -> Result<bool> {
    let mut registry = PackRegistry::with_builtins()?;
    registry.load_from_repo(repo_root)?;
    let packs_of = |deps: &DependencySet| -> BTreeSet<String> {
        registry.active_packs(deps).iter().map(|p| p.id.clone()).collect()
    };
    let active: BTreeSet<String> = active.iter().cloned().collect();

    let mut now = DependencySet::new();
    for facts in changed {
        add_imported_dependencies(&mut now, facts.imports.iter().map(|i| i.module_path.as_str()));
    }
    if !packs_of(&now).is_subset(&active) {
        return Ok(true);
    }

    let touched: HashSet<u32> =
        changed.iter().map(|f| f.file_id).chain(deleted.iter().copied()).map(FileId::raw).collect();
    let mut before = DependencySet::new();
    let mut stmt = db.conn().prepare_cached(
        "SELECT reference_name FROM unresolved_refs
         WHERE file_id = ?1 AND status = 1 AND name_tail GLOB 'module:*'",
    )?;
    for file in &touched {
        let modules = stmt
            .query_map(params![file], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        add_imported_dependencies(&mut before, modules.iter().map(String::as_str));
    }
    let now_active = packs_of(&now);
    let dropped: Vec<String> = packs_of(&before)
        .into_iter()
        .filter(|p| active.contains(p) && !now_active.contains(p))
        .collect();
    if dropped.is_empty() {
        return Ok(false);
    }
    // Another file or a manifest can still ask for the pack.
    let mut rest = discover_dependencies(repo_root, packages, &[], extra_deps);
    let mut stmt = db.conn().prepare_cached(
        "SELECT DISTINCT file_id, reference_name FROM unresolved_refs
         WHERE status = 1 AND name_tail GLOB 'module:*'",
    )?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, u32>(0)?, r.get::<_, String>(1)?)))?;
    for row in rows {
        let (file, module) = row?;
        if !touched.contains(&file) {
            add_imported_dependencies(&mut rest, std::iter::once(module.as_str()));
        }
    }
    let rest = packs_of(&rest);
    Ok(dropped.iter().any(|p| !rest.contains(p)))
}

/// Run [`route_keys::plan`] with the contract engine of the repository.
fn plan_routes(
    db: &PanoDb,
    change: route_keys::Change<'_>,
    reader: &mut FileReader<'_>,
    packages: &[DiscoveredPackage],
    extra_deps: &[String],
    active_packs: &[String],
) -> Result<RoutePlan> {
    let mut engine = ContractEngine::with_defaults()?;
    engine.load_project_packs(reader.repo_root)?;
    let mut deps = discover_dependencies(reader.repo_root, packages, &[], extra_deps);
    for pack in active_packs {
        deps.enable_pack(pack);
    }
    for facts in &change.changed {
        add_imported_dependencies(&mut deps, facts.imports.iter().map(|i| i.module_path.as_str()));
    }
    route_keys::plan(
        db,
        change,
        |files| reader.facts(files),
        |facts| engine.evaluate(facts, &deps).contracts,
    )
}

/// The `ts_query` rules for `repo_root`: built-in packs plus root & nested `.panograph/frameworks/*.toml`.
fn project_queries(repo_root: &Path) -> Result<Arc<TsQuerySet>> {
    project_queries_with_repos(repo_root, &[])
}

fn project_queries_with_repos(repo_root: &Path, nested_prefixes: &[String]) -> Result<Arc<TsQuerySet>> {
    let mut registry = PackRegistry::with_builtins()?;
    let mut loaded = registry.load_from_repo(repo_root)?;
    for pfx in nested_prefixes {
        if let Ok(n) = registry.load_from_repo(&repo_root.join(pfx)) {
            loaded += n;
        }
    }
    if loaded == 0 {
        return Ok(Arc::clone(TsQuerySet::builtin()));
    }
    Ok(Arc::new(TsQuerySet::for_project(&registry)?))
}

/// Take `files` (id, whether it is context only) out of the reader.
fn read_dependent_files(
    reader: &mut FileReader<'_>,
    files: impl Iterator<Item = (FileId, bool)>,
    anchors: &Anchors,
) -> HashMap<FileId, DependentFile> {
    let files: Vec<(FileId, bool)> = files.collect();
    let ids: Vec<FileId> = files.iter().map(|&(f, _)| f).collect();
    reader.read(&ids);
    let read: Vec<_> = files
        .into_iter()
        .filter_map(|(f, context_only)| {
            let &(_, pkg_id, lang_code) = reader.files.get(&f)?;
            Some((f, pkg_id, lang_code, reader.read.remove(&f)?, context_only))
        })
        .collect();
    read.into_par_iter()
        .filter_map(|(file_id, pkg_id, lang_code, (source, extracted), context_only)| {
            let mut facts = SourceFacts::collect(&extracted.language, &source);
            add_uses(&extracted.language, &source, anchors, &mut facts.synth);
            Some((
                file_id,
                DependentFile {
                    pkg_id,
                    lang_code,
                    source,
                    extracted,
                    facts,
                    context_only,
                },
            ))
        })
        .collect()
}

const SYMBOL_COLUMNS: &str = "nid, semantic_hash, file_id, pkg_id, kind, language, flags, arity,
    start_line, end_line, start_col, end_col, sig_hash,
    name, qualified_name, docstring, signature, decorators";

/// Read one [`SYMBOL_COLUMNS`] row. `parent_key` stays empty: containment lives in `edges`.
fn symbol_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AllocatedSymbol> {
    let nid = NodeId(r.get::<_, u32>(0)?);
    let raw_hash: Vec<u8> = r.get(1)?;
    let mut semantic_hash = [0u8; 16];
    if raw_hash.len() == 16 {
        semantic_hash.copy_from_slice(&raw_hash);
    }
    let flags = r.get::<_, u32>(6)?;
    let decorators = r
        .get::<_, Option<String>>(17)?
        .map(|s| {
            s.split('\0')
                .filter(|d| !d.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    Ok(AllocatedSymbol {
        nid,
        semantic_hash,
        file_id: FileId(r.get::<_, u32>(2)?),
        pkg_id: PackageId(r.get::<_, u32>(3)?),
        lang_code: r.get::<_, u8>(5)?,
        flags,
        arity: r.get::<_, u8>(7)?,
        sig_hash: r.get::<_, i64>(12)? as u64,
        local_key: nid.raw().to_string(),
        kind: NodeKind::from_u8(r.get::<_, u8>(4)?).unwrap_or(NodeKind::Function),
        name: r.get::<_, String>(13)?,
        qualified_name: r.get::<_, String>(14)?,
        docstring: r.get(15)?,
        signature: r.get(16)?,
        start_line: r.get::<_, u32>(8)?,
        end_line: r.get::<_, u32>(9)?,
        start_col: r.get::<_, u16>(10)?,
        end_col: r.get::<_, u16>(11)?,
        is_exported: (flags & NODE_FLAG_EXPORTED) != 0,
        is_test: (flags & NODE_FLAG_TEST) != 0,
        parent_key: None,
        decorators,
    })
}

/// Load the persisted symbols of `dependents` and pair them with their fresh extraction.
fn load_dependent_files(
    db: &PanoDb,
    dependents: &HashMap<FileId, DependentFile>,
) -> Result<Vec<ResolvedFileInput>> {
    let mut stmt = db.conn().prepare_cached(&format!(
        "SELECT {SYMBOL_COLUMNS} FROM nodes WHERE file_id = ?1 ORDER BY nid ASC"
    ))?;
    let mut out = Vec::with_capacity(dependents.len());
    for (&fid, dep) in dependents {
        let syms = stmt
            .query_map(params![i64::from(fid.raw())], symbol_from_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        out.push(dependent_file_input(fid, dep, syms));
    }
    Ok(out)
}

/// Map a dependent's freshly extracted `local_key`s onto its persisted `NodeId`s.
///
/// Nodes that extraction does not produce (routes that Pass 4 materialized) are dropped here.
/// Pass 4 skips a route that already exists, so keeping them would lose the route's edges.
fn dependent_file_input(
    fid: FileId,
    dep: &DependentFile,
    mut syms: Vec<AllocatedSymbol>,
) -> ResolvedFileInput {
    let ext = &dep.extracted;
    let position: HashMap<(NodeKind, String, u8), usize> = syms
        .iter()
        .enumerate()
        .map(|(i, s)| ((s.kind, s.qualified_name.clone(), s.arity), i))
        .collect();
    let mut local_key_map: HashMap<String, NodeId> = HashMap::with_capacity(ext.nodes.len());
    let mut live: HashSet<NodeId> = HashSet::with_capacity(syms.len());
    for enode in &ext.nodes {
        let arity = u8::try_from(enode.arity).unwrap_or(255);
        if let Some(&i) = position.get(&(enode.kind, enode.qualified_name.clone(), arity)) {
            local_key_map.insert(enode.local_key.clone(), syms[i].nid);
            live.insert(syms[i].nid);
            syms[i].local_key.clone_from(&enode.local_key);
            syms[i].parent_key.clone_from(&enode.parent_key);
        }
    }
    syms.retain(|s| {
        live.contains(&s.nid) || (dep.context_only && s.kind == NodeKind::Route)
    });
    let mut file_facts = ext.file_facts.clone();
    file_facts.file_id = fid;
    ResolvedFileInput {
        file_id: fid,
        pkg_id: dep.pkg_id,
        rel_path: ext.rel_path.clone(),
        language: ext.language.clone(),
        lang_code: dep.lang_code,
        is_test_file: is_test_file(&ext.rel_path, &syms),
        nodes: syms,
        local_key_map,
        refs: ext.refs.clone(),
        file_facts,
        source: dep.facts.clone(),
    }
}

fn load_allocator_state_excluding(
    db: &PanoDb,
    excluded_fids: &HashSet<FileId>,
    dependents: &HashMap<FileId, DependentFile>,
) -> Result<AllocatorSeedState> {
    let mut occupied = HashSet::new();
    {
        let mut stmt = db.conn().prepare("SELECT nid, file_id, kind FROM nodes")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, u32>(0)?,
                FileId(r.get::<_, u32>(1)?),
                r.get::<_, u8>(2)?,
            ))
        })?;
        for row in rows {
            let (nid, fid, kind) = row?;
            // Pass 4 materializes the routes of a dependent again and must get the same id back.
            let is_rebuilt_route = kind == NodeKind::Route as u8
                && dependents.get(&fid).is_some_and(|d| !d.context_only);
            if !excluded_fids.contains(&fid) && !is_rebuilt_route {
                occupied.insert(nid);
            }
        }
    }

    let mut collisions = HashMap::new();
    {
        let mut stmt = db
            .conn()
            .prepare("SELECT c.raw_hash128, c.nid, n.file_id FROM nid_collisions c JOIN nodes n ON c.nid = n.nid")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                NodeId(r.get::<_, u32>(1)?),
                FileId(r.get::<_, u32>(2)?),
            ))
        })?;
        for row in rows {
            let (raw, nid, fid) = row?;
            if !excluded_fids.contains(&fid) && raw.len() == 16 {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(&raw);
                collisions.insert(arr, nid);
            }
        }
    }

    Ok((occupied, collisions))
}

fn load_untouched_files_from_db(
    db: &PanoDb,
    excluded_fids: &HashSet<FileId>,
    dependents: &HashMap<FileId, DependentFile>,
) -> Result<Vec<ResolvedFileInput>> {
    let conn = db.conn();

    // Load parent containment map (`child_nid -> parent_nid`) for untouched nodes.
    let mut parent_by_child: HashMap<NodeId, NodeId> = HashMap::new();
    {
        let mut stmt = conn.prepare("SELECT src, dst FROM edges WHERE kind = 0")?;
        let rows = stmt.query_map([], |r| {
            Ok((NodeId(r.get::<_, u32>(0)?), NodeId(r.get::<_, u32>(1)?)))
        })?;
        for row in rows {
            let (src, dst) = row?;
            parent_by_child.entry(dst).or_insert(src);
        }
    }

    // Load `Extends`/`Implements` edges (`kind IN (4, 5)`) so Pass 2 hierarchy across untouched
    // base types stays intact during incremental & worktree overlay resolution!
    let mut refs_by_file: HashMap<FileId, Vec<ExtractedRef>> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT e.src, src_n.file_id, dst_n.name, e.kind, e.callsite_line
             FROM edges e
             JOIN nodes src_n ON e.src = src_n.nid
             JOIN nodes dst_n ON e.dst = dst_n.nid
             WHERE e.kind IN (4, 5)",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                NodeId(r.get::<_, u32>(0)?),
                FileId(r.get::<_, u32>(1)?),
                r.get::<_, String>(2)?,
                r.get::<_, u8>(3)?,
                r.get::<_, u32>(4)?,
            ))
        })?;
        for row in rows {
            let (src, fid, dst_name, kind_u8, line) = row?;
            if excluded_fids.contains(&fid) {
                continue;
            }
            if let Some(kind) = EdgeKind::from_u8(kind_u8) {
                refs_by_file
                    .entry(fid)
                    .or_default()
                    .push(ExtractedRef {
                        from_key: src.raw().to_string(),
                        target_name: dst_name,
                        receiver: None,
                        edge_kind: kind,
                        line,
                        col: 0,
                        flags: EdgeFlags::NONE,
                    });
            }
        }
    }

    // What an untouched barrel or re-export file imports/exports is what its importers can reach.
    {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT e.src, src_f.file_id, src_f.path, dst_f.path, e.callsite_line, e.kind
             FROM edges e
             JOIN nodes src_n ON e.src = src_n.nid
             JOIN files src_f ON src_f.file_id = src_n.file_id
             JOIN nodes dst_n ON e.dst = dst_n.nid
             JOIN files dst_f ON dst_f.file_id = dst_n.file_id
             WHERE e.kind IN (?1, ?3) AND src_n.kind = ?2 AND src_f.file_id <> dst_f.file_id",
        )?;
        let rows = stmt.query_map(
            params![
                EdgeKind::Imports as u8,
                NodeKind::File as u8,
                EdgeKind::Exports as u8
            ],
            |r| {
                let from = (NodeId(r.get(0)?), FileId(r.get(1)?), r.get::<_, String>(2)?);
                Ok((from, r.get::<_, String>(3)?, r.get::<_, u32>(4)?, r.get::<_, u8>(5)?))
            },
        )?;
        for row in rows {
            let ((src, fid, path), target_name, line, kind_raw) = row?;
            if !excluded_fids.contains(&fid)
                && (kind_raw == EdgeKind::Exports as u8 || is_barrel_file(&path))
            {
                refs_by_file.entry(fid).or_default().push(ExtractedRef {
                    from_key: src.raw().to_string(),
                    target_name,
                    receiver: None,
                    edge_kind: EdgeKind::Exports,
                    line,
                    col: 0,
                    flags: EdgeFlags::NONE,
                });
            }
        }
    }

    // Track every file whose `File` node has an outgoing `Exports` edge (including same-file
    // aliased exports like `export { a as ax };` where `src_f.file_id == dst_f.file_id`) so
    // untouched files with local aliases or Python re-exports are hydrated on compaction/delete syncs.
    let mut files_with_exports: HashSet<FileId> = HashSet::new();
    {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT src_n.file_id
             FROM edges e
             JOIN nodes src_n ON e.src = src_n.nid
             WHERE e.kind = ?1 AND src_n.kind = ?2",
        )?;
        let rows = stmt.query_map(
            params![EdgeKind::Exports as u8, NodeKind::File as u8],
            |r| Ok(FileId(r.get::<_, u32>(0)?)),
        )?;
        for row in rows {
            let fid = row?;
            if !excluded_fids.contains(&fid) {
                files_with_exports.insert(fid);
            }
        }
    }

    // Load files metadata.
    let mut file_meta: Vec<(FileId, String, PackageId, u8)> = Vec::new();
    {
        let mut stmt = conn.prepare("SELECT file_id, path, pkg_id, language FROM files")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                FileId(r.get::<_, u32>(0)?),
                r.get::<_, String>(1)?,
                PackageId(r.get::<_, u32>(2)?),
                r.get::<_, u8>(3)?,
            ))
        })?;
        for row in rows {
            let entry = row?;
            if !excluded_fids.contains(&entry.0) {
                file_meta.push(entry);
            }
        }
    }

    // Group nodes by `FileId`.
    let mut nodes_by_file: HashMap<FileId, Vec<AllocatedSymbol>> = HashMap::new();
    {
        let mut stmt = conn.prepare(&format!("SELECT {SYMBOL_COLUMNS} FROM nodes"))?;
        let rows = stmt.query_map([], symbol_from_row)?;
        for row in rows {
            let mut sym = row?;
            if !excluded_fids.contains(&sym.file_id) {
                sym.parent_key = parent_by_child.get(&sym.nid).map(|p| p.raw().to_string());
                nodes_by_file.entry(sym.file_id).or_default().push(sym);
            }
        }
    }

    let mut raw_surfaces = db.load_all_file_surfaces(excluded_fids)?;
    let mut out = Vec::with_capacity(file_meta.len());
    for (fid, rel_path, pkg_id, lang_code) in file_meta {
        let mut syms = nodes_by_file.remove(&fid).unwrap_or_default();
        syms.sort_by_key(|s| s.nid);

        if let Some(dep) = dependents.get(&fid) {
            out.push(dependent_file_input(fid, dep, syms));
        } else if let Some(blob) = raw_surfaces.remove(&fid)
            && let Some(surface) = decode_surface(&blob)
        {
            let mut hydrated = surface.hydrate(fid, pkg_id, rel_path, lang_code, syms);
            if hydrated.file_facts.default_export.is_none() {
                hydrated.file_facts.default_export = hydrated
                    .nodes
                    .iter()
                    .find(|s| (s.flags & NODE_FLAG_DEFAULT_EXPORT) != 0)
                    .map(|s| s.name.clone());
            }
            out.push(hydrated);
        } else {
            let local_key_map: HashMap<String, NodeId> = syms
                .iter()
                .map(|s| (s.local_key.clone(), s.nid))
                .collect();
            let is_test_file = is_test_file(&rel_path, &syms);
            let refs = refs_by_file.remove(&fid).unwrap_or_default();
            let lang_str = language_name(lang_code);
            let mut file_facts = FileFacts::new(fid, rel_path.clone(), lang_str);
            file_facts.default_export = syms
                .iter()
                .find(|s| (s.flags & NODE_FLAG_DEFAULT_EXPORT) != 0)
                .map(|s| s.name.clone());
            out.push(ResolvedFileInput {
                file_id: fid,
                pkg_id,
                rel_path: rel_path.clone(),
                language: lang_str.to_owned(),
                lang_code,
                is_test_file,
                nodes: syms,
                local_key_map,
                refs,
                file_facts,
                source: SourceFacts::default(),
            });
        }
    }

    Ok(out)
}

fn load_preserved_contracts_from_db(
    db: &PanoDb,
    excluded_fids: &HashSet<FileId>,
) -> Result<(Vec<EmittedContract>, StoredContractNodes)> {
    let mut stmt = db.conn().prepare(
        "SELECT file_id, contract_type, key, role, seq_order, line, source_tag, meta_json, nid
         FROM contracts",
    )?;
    let rows = stmt.query_map([], |r| {
        let fid = FileId(r.get::<_, u32>(0)?);
        let ctype = ContractKind::from_u8(r.get::<_, u8>(1)?).unwrap_or(ContractKind::Http);
        let key: String = r.get(2)?;
        let role = ContractRole::from_u8(r.get::<_, u8>(3)?).unwrap_or(ContractRole::Producer);
        let seq_order: Option<i64> = r.get(4)?;
        let line: u32 = r.get(5)?;
        let source_tag: Option<String> = r.get(6)?;
        let meta_json: Option<String> = r.get(7)?;
        let symbol_name = meta_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
            .and_then(|v| v.get("symbol_name").and_then(|s| s.as_str()).map(str::to_owned));
        let nid = r.get::<_, Option<u32>>(8)?.map(NodeId);
        let contract = EmittedContract {
            file_id: fid,
            contract_type: ctype,
            key,
            role,
            seq_order: seq_order.and_then(|s| u32::try_from(s).ok()),
            line,
            symbol_name,
            framework_id: source_tag.unwrap_or_else(|| "persisted".to_owned()),
        };
        Ok((contract, nid))
    })?;
    let mut out = Vec::new();
    let mut stored_nodes = StoredContractNodes::new();
    for row in rows {
        let (c, nid) = row?;
        if excluded_fids.contains(&c.file_id) {
            continue;
        }
        if let Some(nid) = nid.filter(|_| c.role == ContractRole::Producer) {
            stored_nodes.insert((c.file_id, c.line, c.key.clone()), nid);
        }
        out.push(c);
    }
    Ok((out, stored_nodes))
}

fn metadata_mtime_ns(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn unix_timestamp_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn derive_snapshot_nonce(epoch: u64, repo_fp: &[u8; 32], ignore_fp: &[u8; 32]) -> u64 {
    let mut buf = Vec::with_capacity(80);
    buf.extend_from_slice(&epoch.to_le_bytes());
    buf.extend_from_slice(repo_fp);
    buf.extend_from_slice(ignore_fp);
    buf.extend_from_slice(&unix_timestamp_secs().to_le_bytes());
    xxh3_64(&buf)
}

fn parse_commit_oid_20(hex_oid: &str) -> [u8; 20] {
    let mut out = [0u8; 20];
    if let Some(bytes) = hex_decode(hex_oid.trim()) {
        let len = bytes.len().min(20);
        out[..len].copy_from_slice(&bytes[..len]);
    }
    out
}
