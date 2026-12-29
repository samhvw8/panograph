//! Phase 0 synchronous diagnostic facade (`pano-query::diagnostics`).
//!
//! Strictly zero `tokio`, `hyper`, or `axum` dependencies and strictly read-only
//! (never mutates `.panograph/` or `.codegraph/`).

use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use pano_core::{
    EffectiveConfig, SemVer, UpgradeClass, VersionEnvelope, classify_upgrade,
};
use pano_storage::{
    CgSnapshot, CurrentManifest, DbOpenMode, DeltaGraph, FLAG_HAS_OBSERVED, FLAG_IS_PORTABLE, GraphHeader,
    HEADER_SIZE, LegacyV18Store, RoOpenOptions, WorktreeManifest,
    manifest::{CURRENT_MANIFEST_FILE, WORKTREE_MANIFEST_FILE},
    open_db_ro,
};
use pano_workspace::{
    DiscoveredPackage, GitCheckout, IgnoreProvenance, IgnoreSource, IgnoreStack,
    IgnoreStackOptions, NestedRepoEntry, ResolvedIndex, discover_packages, discover_repo,
    resolve_index_root,
};
use serde::{Deserialize, Serialize};

use crate::{QueryError, Result};

/// One-shot CLI ignore overrides passed into [`why_ignored_report`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliIgnoreOptions {
    pub ignore_files: Vec<PathBuf>,
    pub excludes: Vec<String>,
    pub no_ignore: bool,
}

impl CliIgnoreOptions {
    /// Extract CLI ignore overrides from an already-resolved [`EffectiveConfig`].
    #[must_use]
    pub fn from_effective_config(config: &EffectiveConfig) -> Self {
        let mut excludes = config.ignore.excludes.clone();
        for pat in &config.cli_excludes {
            if !excludes.contains(pat) {
                excludes.push(pat.clone());
            }
        }
        Self {
            ignore_files: config.cli_ignore_files.iter().map(PathBuf::from).collect(),
            excludes,
            no_ignore: config.no_ignore,
        }
    }
}

/// Output of [`worktree_report`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeReport {
    pub checkout: GitCheckout,
    pub repo_root: String,
    pub repo_fingerprint: String,
    pub head_oid: Option<String>,
    pub packages: Vec<DiscoveredPackage>,
    pub git_detection_us: u64,
    pub total_us: u64,
}

/// Output of [`why_ignored_report`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhyIgnoredReport {
    pub repo_root: String,
    pub path: String,
    /// The path is on disk. An ignore rule can match one that is not.
    pub exists: bool,
    pub provenance: IgnoreProvenance,
    pub ignore_fingerprint: String,
    pub active_sources: Vec<IgnoreSource>,
    pub timing_us: u64,
}

/// Binary header statistics decoded from `graph.cg`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphHeaderStats {
    pub path: String,
    pub format_ver: u16,
    pub schema_ver: u16,
    pub extractor_abi_ver: u16,
    pub min_reader_ver: String,
    pub snapshot_epoch: u64,
    pub snapshot_nonce: u64,
    pub delta_seq: u32,
    pub node_count: u32,
    pub edge_count: u32,
    pub file_count: u32,
    pub pkg_count: u32,
    pub file_len: u64,
    pub is_portable: bool,
    pub has_observed: bool,
}

impl GraphHeaderStats {
    fn from_header(path: &Path, h: &GraphHeader) -> Self {
        Self {
            path: path.display().to_string(),
            format_ver: h.format_ver,
            schema_ver: h.schema_ver,
            extractor_abi_ver: h.extractor_abi_ver,
            min_reader_ver: SemVer::unpack_u32(h.min_reader_ver).to_string(),
            snapshot_epoch: h.snapshot_epoch,
            snapshot_nonce: h.snapshot_nonce,
            delta_seq: h.delta_seq,
            node_count: h.node_count,
            edge_count: h.edge_count,
            file_count: h.file_count,
            pkg_count: h.pkg_count,
            file_len: h.file_len,
            is_portable: (h.flags & FLAG_IS_PORTABLE) != 0,
            has_observed: (h.flags & FLAG_HAS_OBSERVED) != 0,
        }
    }
}

/// What the synced files changed on top of the base graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaStats {
    pub seq: u32,
    pub added: u64,
    pub tombstoned: u64,
}

/// Status details for a native `.panograph/` D1 index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanographIndexStatus {
    pub manifest: CurrentManifest,
    pub upgrade_class: UpgradeClass,
    pub graph_stats: Option<GraphHeaderStats>,
    pub graph_error: Option<String>,
    pub delta_present: bool,
    /// The counts of `graph_stats` do not include these nodes. `None` right after a full index.
    #[serde(default)]
    pub delta_stats: Option<DeltaStats>,
    pub db_present: bool,
    pub db_open_mode: Option<String>,
    pub db_ignore_fingerprint: Option<String>,
    pub ignore_fingerprint_matches_db: Option<bool>,
    /// Pins the base graph that a linked worktree reads. `None` before its first query.
    pub worktree_manifest: Option<WorktreeManifest>,
    /// The worktree has an `overlay.cg` with its own changes on top of the base graph.
    #[serde(default)]
    pub overlay_present: bool,
    /// Nested git repositories indexed inside an umbrella polyrepo root.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nested_repos: Vec<NestedRepoEntry>,
    /// Active nested repository prefix when `cwd` is inside an umbrella child or prefix worktree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_repo_prefix: Option<String>,
    /// Enclosing umbrella root path when attached via umbrella fallback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub umbrella_root: Option<String>,
}

/// Strictly read-only summary for a legacy `v18` `.codegraph/codegraph.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyCodegraphStatus {
    pub db_path: String,
    pub schema_version: u32,
    pub file_count: u64,
    pub node_count: u64,
    pub edge_count: u64,
    pub has_nodes_fts: bool,
    pub has_object_members_fts: bool,
    pub has_file_content_fts: bool,
    pub open_mode: String,
    pub hint: String,
}

/// Discovered index backend state for [`StatusReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IndexState {
    Panograph(Box<PanographIndexStatus>),
    LegacyCodegraph(LegacyCodegraphStatus),
    NotIndexed,
}

/// Output of [`status_report`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    pub repo_root: String,
    pub checkout: GitCheckout,
    pub repo_fingerprint: String,
    pub head_oid: Option<String>,
    pub binary_version: VersionEnvelope,
    pub index: IndexState,
    pub ignore_fingerprint: String,
    pub active_ignore_sources: Vec<IgnoreSource>,
    pub effective_config: EffectiveConfig,
    pub read_only: bool,
    pub legacy_compat: bool,
    pub worktree_overlay: bool,
    pub snapshot_epoch: u64,
    pub timing_us: u64,
}

/// Detect repository/worktree classification, `repo_fingerprint`, `head_oid`, monorepo packages,
/// and exact timing in microseconds.
pub fn worktree_report(cwd: &Path) -> Result<WorktreeReport> {
    let total_start = Instant::now();
    let git_start = Instant::now();
    let discovery = discover_repo(cwd)?;
    let git_detection_us = elapsed_us(git_start);

    let packages = discover_packages(discovery.root())?;
    let total_us = elapsed_us(total_start);

    Ok(WorktreeReport {
        repo_root: discovery.root().display().to_string(),
        repo_fingerprint: discovery.repo_fingerprint_hex(),
        head_oid: discovery.head_oid,
        checkout: discovery.checkout,
        packages,
        git_detection_us,
        total_us,
    })
}

/// Evaluate exact 5-layer ignore provenance for `path` together with all active ignore sources.
pub fn why_ignored_report(
    cwd: &Path,
    path: &Path,
    config: &EffectiveConfig,
    cli_opts: &CliIgnoreOptions,
) -> Result<WhyIgnoredReport> {
    let start = Instant::now();
    let discovery = discover_repo(cwd)?;
    let repo_root = discovery.root();

    let mut stack_opts = IgnoreStackOptions::from_effective_config(config);
    for extra_file in &cli_opts.ignore_files {
        if !stack_opts.cli_ignore_files.contains(extra_file) {
            stack_opts.cli_ignore_files.push(extra_file.clone());
        }
    }
    for extra_glob in &cli_opts.excludes {
        if !stack_opts.cli_excludes.contains(extra_glob) {
            stack_opts.cli_excludes.push(extra_glob.clone());
        }
    }
    stack_opts.no_ignore |= cli_opts.no_ignore;

    let stack = IgnoreStack::build(repo_root, discovery.common_dir(), stack_opts)?;
    let rel_path = normalize_target_rel_path(repo_root, cwd, path)?;
    let provenance = stack.why_ignored(&rel_path)?;
    let exists = repo_root.join(&rel_path).symlink_metadata().is_ok();
    let ignore_fingerprint = hex_encode(&stack.fingerprint_loaded_sources());
    let active_sources = stack.active_sources();

    Ok(WhyIgnoredReport {
        repo_root: repo_root.display().to_string(),
        path: rel_path,
        exists,
        provenance,
        ignore_fingerprint,
        active_sources,
        timing_us: elapsed_us(start),
    })
}

/// Inspect repository/worktree state, active ignore stack + `ignore_fingerprint`,
/// `.panograph/` D1 manifest & `graph.cg` header stats, or legacy `.codegraph/codegraph.db`
/// (`v18` strictly read-only summary with zero disk writes).
pub fn status_report(cwd: &Path, config: &EffectiveConfig) -> Result<StatusReport> {
    let start = Instant::now();
    let resolved = resolve_index_root(cwd)?;
    let discovery = resolved.discovery().clone();
    let repo_root = discovery.root().to_path_buf();
    let repo_fingerprint = discovery.repo_fingerprint_hex();
    let binary_version = VersionEnvelope::current();

    let stack = IgnoreStack::from_effective_config(&repo_root, discovery.common_dir(), config)?;
    let ignore_fingerprint = hex_encode(&stack.fingerprint_loaded_sources());
    let active_ignore_sources = stack.active_sources();

    let own_dir = repo_root.join(".panograph");
    let (pano_dir, active_repo_prefix, umbrella_root) = match &resolved {
        ResolvedIndex::WorktreeOverlay {
            base_root,
            base_prefix,
            ..
        } => {
            let base_pano = base_root.join(".panograph");
            let dir = if !own_dir.join(CURRENT_MANIFEST_FILE).is_file()
                && base_pano.join(CURRENT_MANIFEST_FILE).is_file()
            {
                base_pano
            } else {
                own_dir.clone()
            };
            let umb = base_prefix
                .as_ref()
                .map(|_| base_root.display().to_string());
            (dir, base_prefix.clone(), umb)
        }
        ResolvedIndex::UmbrellaChild {
            umbrella_root,
            child_prefix,
            ..
        } => (
            umbrella_root.join(".panograph"),
            Some(child_prefix.clone()),
            Some(umbrella_root.display().to_string()),
        ),
        ResolvedIndex::LegacyCodegraph {
            repo_root: idx_root,
            umbrella_prefix,
            ..
        } => (
            idx_root.join(".panograph"),
            umbrella_prefix.clone(),
            umbrella_prefix.as_ref().map(|_| idx_root.display().to_string()),
        ),
        _ => (own_dir.clone(), None, None),
    };
    let manifest_path = pano_dir.join(CURRENT_MANIFEST_FILE);
    let legacy_db_path = match &resolved {
        ResolvedIndex::LegacyCodegraph {
            repo_root: idx_root, ..
        } => idx_root.join(".codegraph/codegraph.db"),
        _ => repo_root.join(".codegraph/codegraph.db"),
    };
    let ro_opts = RoOpenOptions::default();

    let mut read_only = false;
    let mut legacy_compat = false;
    let mut worktree_overlay = matches!(resolved, ResolvedIndex::WorktreeOverlay { .. })
        || discovery.checkout.is_worktree();
    let mut snapshot_epoch = 0u64;
    let mut nested_repos: Vec<NestedRepoEntry> = Vec::new();

    let index = if manifest_path.is_file() {
        let manifest = CurrentManifest::read_from(&manifest_path)?;
        snapshot_epoch = manifest.epoch;
        let upgrade_class = classify_upgrade(&manifest.version_envelope, &binary_version);

        let graph_filename = manifest.base_graph_filename();
        let snapshots_graph = pano_dir.join("snapshots").join(&graph_filename);
        let direct_graph = pano_dir.join(&graph_filename);
        let graph_path = if snapshots_graph.is_file() {
            Some(snapshots_graph)
        } else if direct_graph.is_file() {
            Some(direct_graph)
        } else {
            None
        };

        let (graph_stats, graph_error) = match graph_path {
            Some(path) => inspect_graph_header(&path),
            None => (None, None),
        };

        let delta_path = manifest.delta_graph_filename().and_then(|name| {
            [pano_dir.join("snapshots").join(&name), pano_dir.join(&name)]
                .into_iter()
                .find(|path| path.is_file())
        });
        let delta_present = delta_path.is_some();
        let delta = delta_path.map(|path| DeltaGraph::open(&path)).transpose();
        let graph_error = graph_error.or(delta.as_ref().err().map(ToString::to_string));
        let delta_stats = delta.ok().flatten().map(|d| DeltaStats {
            seq: d.delta_seq,
            added: d.added_nodes.len() as u64,
            tombstoned: d.tombstone_nids.len(),
        });

        let db_path = pano_dir.join("panograph.db");
        let db_present = db_path.is_file();
        let mut db_open_mode = None;
        let mut db_ignore_fingerprint = None;
        let mut ignore_fingerprint_matches_db = None;

        if db_present {
            let db = open_db_ro(&db_path, &ro_opts)?;
            if matches!(
                db.open_mode(),
                DbOpenMode::ReadOnlyImmutable | DbOpenMode::ReadOnlyCheckpointedCache { .. }
            ) {
                read_only = true;
            }
            db_open_mode = Some(format_open_mode(db.open_mode()));
            db_ignore_fingerprint = db.get_metadata("ignore_fingerprint")?;
            nested_repos = db
                .get_metadata(pano_resolve::META_NESTED_REPOS)?
                .and_then(|raw| serde_json::from_str::<Vec<NestedRepoEntry>>(&raw).ok())
                .unwrap_or_default();
            // The fingerprint holds source paths, so it differs between two checkouts of one repo.
            if let Some(stored) = db_ignore_fingerprint.as_ref().filter(|_| pano_dir == own_dir) {
                ignore_fingerprint_matches_db = Some(stored == &ignore_fingerprint);
            }
        }

        let wt_manifest_path = own_dir.join(WORKTREE_MANIFEST_FILE);
        let worktree_manifest = if wt_manifest_path.is_file() {
            worktree_overlay = true;
            let wt_manifest = WorktreeManifest::read_from(&wt_manifest_path)?;
            // Queries in the worktree answer from the pinned base, which can be older.
            snapshot_epoch = wt_manifest.base_epoch;
            Some(wt_manifest)
        } else {
            None
        };

        IndexState::Panograph(Box::new(PanographIndexStatus {
            manifest,
            upgrade_class,
            graph_stats,
            graph_error,
            delta_present,
            delta_stats,
            db_present,
            db_open_mode,
            db_ignore_fingerprint,
            ignore_fingerprint_matches_db,
            worktree_manifest,
            overlay_present: own_dir.join("overlay.cg").is_file(),
            nested_repos,
            active_repo_prefix,
            umbrella_root,
        }))
    } else if legacy_db_path.is_file() {
        let store = LegacyV18Store::open(&legacy_db_path, &ro_opts)?;
        let summary = store.summary()?;
        read_only = true;
        legacy_compat = true;

        IndexState::LegacyCodegraph(LegacyCodegraphStatus {
            db_path: legacy_db_path.display().to_string(),
            schema_version: summary.schema_version,
            file_count: summary.file_count,
            node_count: summary.node_count,
            edge_count: summary.edge_count,
            has_nodes_fts: summary.has_nodes_fts,
            has_object_members_fts: summary.has_object_members_fts,
            has_file_content_fts: summary.has_file_content_fts,
            open_mode: format_open_mode(&summary.open_mode),
            hint: "legacy .codegraph/ index is strictly read-only (edits do not auto-sync); ask the user before running 'pano init' or 'pano migrate' to initialize .panograph/.".to_string(),
        })
    } else {
        IndexState::NotIndexed
    };

    Ok(StatusReport {
        repo_root: repo_root.display().to_string(),
        checkout: discovery.checkout,
        repo_fingerprint,
        head_oid: discovery.head_oid,
        binary_version,
        index,
        ignore_fingerprint,
        active_ignore_sources,
        effective_config: config.clone(),
        read_only,
        legacy_compat,
        worktree_overlay,
        snapshot_epoch,
        timing_us: elapsed_us(start),
    })
}

fn inspect_graph_header(path: &Path) -> (Option<GraphHeaderStats>, Option<String>) {
    match CgSnapshot::open(path) {
        Ok(snap) => (Some(GraphHeaderStats::from_header(path, snap.header())), None),
        Err(open_err) => {
            // Best-effort header peek so Class 4 newer formats or corrupt files still surface
            // actionable diagnostic metadata without failing `pano check --status`.
            let fallback = read_raw_header(path)
                .ok()
                .map(|h| GraphHeaderStats::from_header(path, &h));
            (fallback, Some(open_err.to_string()))
        }
    }
}

fn read_raw_header(path: &Path) -> std::io::Result<GraphHeader> {
    let mut f = File::open(path)?;
    let mut buf = [0u8; HEADER_SIZE];
    f.read_exact(&mut buf)?;
    GraphHeader::from_le_bytes(&buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
}

fn format_open_mode(mode: &DbOpenMode) -> String {
    match mode {
        DbOpenMode::ReadWrite => "read_write".to_string(),
        DbOpenMode::ReadOnlyDirect => "read_only_direct".to_string(),
        DbOpenMode::ReadOnlyImmutable => "read_only_immutable".to_string(),
        DbOpenMode::ReadOnlyCheckpointedCache { .. } => "read_only_checkpointed_cache".to_string(),
    }
}

fn normalize_target_rel_path(repo_root: &Path, cwd: &Path, target: &Path) -> Result<String> {
    let cwd_dir = if cwd.is_file() {
        cwd.parent().unwrap_or(cwd)
    } else {
        cwd
    };
    let canonical_cwd = fs::canonicalize(cwd_dir).unwrap_or_else(|_| cwd_dir.to_path_buf());

    let raw_rel = if target.is_absolute() {
        if let Ok(stripped) = target.strip_prefix(repo_root) {
            stripped.to_path_buf()
        } else {
            let resolved = canonicalize_with_nonexistent_tail(target);
            resolved
                .strip_prefix(repo_root)
                .map(Path::to_path_buf)
                .map_err(|_| QueryError::PathOutsideRepo {
                    path: target.display().to_string(),
                    repo_root: repo_root.display().to_string(),
                })?
        }
    } else {
        let cwd_sub = canonical_cwd
            .strip_prefix(repo_root)
            .ok()
            .filter(|p| !p.as_os_str().is_empty());

        match cwd_sub {
            Some(_) if !canonical_cwd.join(target).exists() && repo_root.join(target).exists() => {
                target.to_path_buf()
            }
            Some(sub) => sub.join(target),
            None => target.to_path_buf(),
        }
    };

    let mut parts: Vec<String> = Vec::new();
    for comp in raw_rel.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err(QueryError::PathOutsideRepo {
                        path: target.display().to_string(),
                        repo_root: repo_root.display().to_string(),
                    });
                }
            }
            Component::Normal(seg) => {
                parts.push(seg.to_string_lossy().replace('\\', "/"));
            }
            Component::RootDir | Component::Prefix(_) => {}
        }
    }

    let joined = parts.join("/");
    if joined.is_empty() {
        return Err(QueryError::EmptyTargetPath);
    }
    Ok(joined)
}

fn canonicalize_with_nonexistent_tail(path: &Path) -> PathBuf {
    let mut tail = Vec::new();
    let mut cursor = path;
    while !cursor.exists() {
        if let Some(name) = cursor.file_name() {
            tail.push(name.to_os_string());
        }
        match cursor.parent() {
            Some(parent) => cursor = parent,
            None => return path.to_path_buf(),
        }
    }
    let mut base = fs::canonicalize(cursor).unwrap_or_else(|_| cursor.to_path_buf());
    for seg in tail.into_iter().rev() {
        base.push(seg);
    }
    base
}

fn elapsed_us(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pano_core::{CliOverrides, EnvOverrides, UserConfig};
    use tempfile::TempDir;

    fn default_effective() -> EffectiveConfig {
        EffectiveConfig::resolve(
            &UserConfig::default(),
            None,
            &EnvOverrides::default(),
            &CliOverrides::default(),
        )
        .unwrap()
    }

    #[test]
    fn worktree_report_handles_non_git_directory_and_discovers_cargo_package() {
        let tmp = TempDir::new().unwrap();
        fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();

        let report = worktree_report(tmp.path()).unwrap();
        assert!(matches!(report.checkout, GitCheckout::NotGitRepo { .. }));
        assert_eq!(report.repo_fingerprint.len(), 64);
        assert!(report.head_oid.is_none());
        assert_eq!(report.packages.len(), 1);
        assert_eq!(report.packages[0].name, "demo");
    }

    #[test]
    fn why_ignored_report_explains_project_and_negation_rules() {
        let tmp = TempDir::new().unwrap();
        fs::create_dir_all(tmp.path().join("src")).unwrap();
        fs::write(tmp.path().join("src/a.log"), "hello").unwrap();
        fs::write(tmp.path().join("src/keep.log"), "keep").unwrap();
        fs::write(
            tmp.path().join(".panographignore"),
            "*.log\n!src/keep.log\n",
        )
        .unwrap();

        let cfg = default_effective();
        let ignored = why_ignored_report(
            tmp.path(),
            Path::new("src/a.log"),
            &cfg,
            &CliIgnoreOptions::default(),
        )
        .unwrap();
        assert!(ignored.provenance.ignored);
        assert_eq!(
            ignored.provenance.source_file.as_deref(),
            Some(".panographignore")
        );
        assert_eq!(ignored.provenance.line_no, Some(1));
        assert_eq!(ignored.provenance.pattern.as_deref(), Some("*.log"));

        let kept = why_ignored_report(
            tmp.path(),
            Path::new("src/keep.log"),
            &cfg,
            &CliIgnoreOptions::default(),
        )
        .unwrap();
        assert!(!kept.provenance.ignored);
        assert!(kept.provenance.negated);
        assert_eq!(kept.provenance.line_no, Some(2));
        assert!(!kept.active_sources.is_empty());
    }

    #[test]
    fn status_report_detects_not_indexed_cleanly() {
        let tmp = TempDir::new().unwrap();
        let cfg = default_effective();
        let report = status_report(tmp.path(), &cfg).unwrap();
        assert!(matches!(report.index, IndexState::NotIndexed));
        assert_eq!(report.ignore_fingerprint.len(), 64);
        assert!(!report.read_only);
        assert!(!report.legacy_compat);
    }
}
