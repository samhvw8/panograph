//! Unified, idempotent `pano migrate` engine.
//!
//! Handles:
//! - Legacy `.codegraph/codegraph.db` (`v18`) + `.codegraphignore` non-destructive migration
//!   into `.panograph/` + `.panographignore` (keeps `.codegraph/` intact unless `--prune-legacy`).
//! - Versioned SQLite `MigrationStep` chains (`v1 -> v2 -> ...`) with automatic timestamped
//!   `.bak.<YYYYMMDDTHHMMSSZ>` backups before mutating user TOML configs or DBs.
//! - `--check`, `--dry-run`, and `--prune-legacy` flags with zero writes on `--check`/`--dry-run`
//!   and idempotent `UpToDate` reporting on re-runs.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use pano_core::{
    CURRENT_TOML_SCHEMA_VERSION, FileId, MigrationAction, MigrationPlan, MigrationRegistry,
    MigrationStep, NodeId, NodeIdAllocator, PackageId, UpgradeClass, VersionEnvelope,
    classify_upgrade, validate_repo_rel_path, validate_toml_schema_version,
};
use rusqlite::{Transaction, params};

use crate::cg_format::{CgSnapshot, CgSnapshotBuilder};
use crate::db::{
    EdgeRow, FileRecord, NodeRow, RoOpenOptions, open_db_rw, probe_dir_writable,
    unix_timestamp_secs,
};
use crate::legacy_v18::{LegacyV18Store, is_legacy_v18_db};
use crate::manifest::{
    CURRENT_MANIFEST_FILE, CurrentManifest, WriteLock, ensure_index_dir, guard_write_access,
};
use crate::{Result, StorageError};

/// Execution flags for [`MigrationRunner::run`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MigrateOptions {
    /// Inspect only: report whether migrations are pending without writing to disk.
    pub check: bool,
    /// Print/return exact ordered migration plan with zero disk writes.
    pub dry_run: bool,
    /// Remove legacy `.codegraph/` ONLY after verifying migrated `.panograph/` passes
    /// `xxh3_128` + `PRAGMA integrity_check`.
    pub prune_legacy: bool,
}

/// Outcome returned by [`MigrationRunner::run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrateOutcome {
    /// Already at current `VersionEnvelope` and TOML schema version; zero changes made.
    UpToDate,
    /// Returned under `--check` or `--dry-run` when migrations are pending (zero disk writes).
    Pending { plan: MigrationPlan },
    /// Live migration succeeded.
    Migrated {
        plan: MigrationPlan,
        backups: Vec<PathBuf>,
        migrated_files: usize,
        migrated_nodes: usize,
        migrated_edges: usize,
        pruned_legacy: bool,
    },
    /// On-disk index or TOML requires a newer `pano` binary (Class 4).
    UnsupportedNewer {
        required_min_ver: String,
        current_ver: String,
        upgrade_cmd: String,
    },
}

/// Executable SQLite schema migration step paired with [`pano_core::MigrationStep`].
pub trait SqliteMigrationStep: MigrationStep {
    /// Apply this transactional SQLite migration step (`source_version -> target_version`).
    fn apply(&self, tx: &Transaction<'_>) -> Result<()>;
}

/// Built-in additive SQLite migration `v1 -> v2` adding `file_surfaces` and `file_deps`.
pub struct V1ToV2FileSurfacesAndDepsStep;

impl MigrationStep for V1ToV2FileSurfacesAndDepsStep {
    fn id(&self) -> &'static str {
        "v1_to_v2_file_surfaces_and_deps"
    }

    fn source_version(&self) -> u32 {
        1
    }

    fn target_version(&self) -> u32 {
        2
    }

    fn description(&self) -> &'static str {
        "Add persisted file_surfaces and recorded file_deps tables"
    }

    fn is_breaking(&self) -> bool {
        false
    }
}

impl SqliteMigrationStep for V1ToV2FileSurfacesAndDepsStep {
    fn apply(&self, tx: &Transaction<'_>) -> Result<()> {
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS file_surfaces (
                 file_id      INTEGER PRIMARY KEY REFERENCES files(file_id) ON DELETE CASCADE,
                 surface_blob BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS file_deps (
                 dep_hash     INTEGER NOT NULL,
                 file_id      INTEGER NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
                 PRIMARY KEY (dep_hash, file_id)
             ) WITHOUT ROWID;
             CREATE INDEX IF NOT EXISTS idx_file_deps_file ON file_deps(file_id);",
        )?;
        Ok(())
    }
}

/// Built-in additive SQLite migration `v2 -> v3` adding `edges.confidence`,
/// `file_bm25_stats`, and `file_content_vocab` (`fts5vocab`).
pub struct V2ToV3EdgeProvenanceAndBm25Step;

impl MigrationStep for V2ToV3EdgeProvenanceAndBm25Step {
    fn id(&self) -> &'static str {
        "v2_to_v3_edge_provenance_and_bm25"
    }

    fn source_version(&self) -> u32 {
        2
    }

    fn target_version(&self) -> u32 {
        3
    }

    fn description(&self) -> &'static str {
        "Add edges.confidence, file_bm25_stats, and file_content_vocab for W1.1/W1.2"
    }

    fn is_breaking(&self) -> bool {
        false
    }
}

impl SqliteMigrationStep for V2ToV3EdgeProvenanceAndBm25Step {
    fn apply(&self, tx: &Transaction<'_>) -> Result<()> {
        crate::db::apply_v2_to_v3_upgrade(tx)?;
        Ok(())
    }
}

/// Unified, idempotent migration runner for a repository root.
pub struct MigrationRunner {
    current_env: VersionEnvelope,
    steps: Vec<Box<dyn SqliteMigrationStep>>,
    ro_cache_dir: Option<PathBuf>,
}

impl Default for MigrationRunner {
    fn default() -> Self {
        let mut runner = Self::new(VersionEnvelope::current());
        runner.register_step(Box::new(V1ToV2FileSurfacesAndDepsStep));
        runner.register_step(Box::new(V2ToV3EdgeProvenanceAndBm25Step));
        runner
    }
}

impl MigrationRunner {
    /// Create a runner targeting `current_env`.
    #[must_use]
    pub fn new(current_env: VersionEnvelope) -> Self {
        Self {
            current_env,
            steps: Vec::new(),
            ro_cache_dir: None,
        }
    }

    /// Override the isolated RO cache directory used when reading read-only legacy DBs.
    #[must_use]
    pub fn with_ro_cache_dir(mut self, dir: PathBuf) -> Self {
        self.ro_cache_dir = Some(dir);
        self
    }

    /// Register a versioned SQLite migration step (`vN -> vN+1`).
    pub fn register_step(&mut self, step: Box<dyn SqliteMigrationStep>) {
        self.steps.push(step);
        self.steps
            .sort_by_key(|s| (s.source_version(), s.target_version(), s.id()));
    }

    /// Execute or preview migrations for `repo_root`.
    pub fn run(&self, repo_root: &Path, opts: MigrateOptions) -> Result<MigrateOutcome> {
        let outcome = self.run_steps(repo_root, opts)?;
        // An index from before the ignore file existed gets one, also when it is up to date.
        let pano_dir = repo_root.join(".panograph");
        let settled = matches!(outcome, MigrateOutcome::UpToDate | MigrateOutcome::Migrated { .. });
        if settled
            && !opts.check
            && !opts.dry_run
            && pano_dir.join(CURRENT_MANIFEST_FILE).exists()
            && probe_dir_writable(&pano_dir)
        {
            ensure_index_dir(&pano_dir)?;
        }
        Ok(outcome)
    }

    fn run_steps(&self, repo_root: &Path, opts: MigrateOptions) -> Result<MigrateOutcome> {
        let pano_dir = repo_root.join(".panograph");
        let legacy_dir = repo_root.join(".codegraph");
        let legacy_db_path = legacy_dir.join("codegraph.db");
        let manifest_path = pano_dir.join(CURRENT_MANIFEST_FILE);
        let config_toml_path = pano_dir.join("config.toml");

        let ro_opts = RoOpenOptions {
            ro_cache_dir: self.ro_cache_dir.clone(),
        };

        // 1. Validate `.panograph/config.toml` if present (check `schema_version`).
        let toml_needs_upgrade = if config_toml_path.exists() {
            let raw = fs::read_to_string(&config_toml_path)?;
            match validate_toml_schema_version(&raw) {
                Ok(_) => false,
                Err(pano_core::ConfigError::MissingSchemaVersion)
                | Err(pano_core::ConfigError::OutdatedSchemaVersion { .. }) => true,
                Err(err) => return Err(StorageError::Config(err)),
            }
        } else {
            false
        };

        let has_pano_manifest = manifest_path.exists();
        let has_legacy_v18 = !has_pano_manifest && is_legacy_v18_db(&legacy_db_path, &ro_opts)?;

        // Case A: Legacy `.codegraph/codegraph.db` migration into `.panograph/`.
        if has_legacy_v18 {
            let mut actions = vec![MigrationAction::MigrateLegacyCodegraph {
                prune_legacy: opts.prune_legacy,
            }];
            let mut touched = vec![
                ".panograph/panograph.db".to_string(),
                ".panograph/snapshots/graph.1.cg".to_string(),
                ".panograph/current.manifest".to_string(),
            ];
            if repo_root.join(".codegraphignore").exists()
                && !repo_root.join(".panographignore").exists()
            {
                touched.push(".panographignore".to_string());
            }
            if toml_needs_upgrade {
                actions.push(MigrationAction::BackupFile {
                    src: ".panograph/config.toml".to_string(),
                });
                actions.push(MigrationAction::MigrateToml {
                    path: ".panograph/config.toml".to_string(),
                    from_ver: 0,
                    to_ver: CURRENT_TOML_SCHEMA_VERSION,
                });
                touched.push(".panograph/config.toml".to_string());
            }
            actions.push(MigrationAction::FlipManifest);

            let plan = MigrationPlan {
                upgrade_class: UpgradeClass::BreakingShadowRebuild,
                dry_run: opts.dry_run || opts.check,
                actions,
                touched_files: touched,
                requires_backup: toml_needs_upgrade,
            };

            if opts.check || opts.dry_run {
                return Ok(MigrateOutcome::Pending { plan });
            }

            return self.execute_legacy_migration(
                repo_root,
                &legacy_dir,
                &legacy_db_path,
                &pano_dir,
                toml_needs_upgrade,
                opts.prune_legacy,
                plan,
                &ro_opts,
            );
        }

        // Case B: Existing `.panograph/current.manifest` version-envelope evaluation.
        if has_pano_manifest {
            let manifest = CurrentManifest::read_from(&manifest_path)?;
            let class = classify_upgrade(&manifest.version_envelope, &self.current_env);

            if let UpgradeClass::UnsupportedNewerIndex {
                required_min_ver,
                current_ver,
                upgrade_cmd,
            } = class
            {
                return Ok(MigrateOutcome::UnsupportedNewer {
                    required_min_ver,
                    current_ver,
                    upgrade_cmd,
                });
            }

            let mut plan = self.build_plan(
                &manifest.version_envelope,
                opts.dry_run || opts.check,
            )?;

            if toml_needs_upgrade {
                plan.requires_backup = true;
                plan.actions.push(MigrationAction::BackupFile {
                    src: ".panograph/config.toml".to_string(),
                });
                plan.actions.push(MigrationAction::MigrateToml {
                    path: ".panograph/config.toml".to_string(),
                    from_ver: 0,
                    to_ver: CURRENT_TOML_SCHEMA_VERSION,
                });
                plan.touched_files.push(".panograph/config.toml".to_string());
            }

            if plan.is_up_to_date() && !toml_needs_upgrade {
                // Handle explicit --prune-legacy if legacy dir still lingers after a prior migration.
                if opts.prune_legacy && legacy_dir.exists() {
                    if opts.check || opts.dry_run {
                        let prune_plan = MigrationPlan {
                            upgrade_class: UpgradeClass::UpToDate,
                            dry_run: true,
                            actions: vec![MigrationAction::MigrateLegacyCodegraph {
                                prune_legacy: true,
                            }],
                            touched_files: vec![".codegraph".to_string()],
                            requires_backup: false,
                        };
                        return Ok(MigrateOutcome::Pending { plan: prune_plan });
                    }
                    verify_panograph_integrity(&pano_dir, &manifest)?;
                    fs::remove_dir_all(&legacy_dir)?;
                    return Ok(MigrateOutcome::Migrated {
                        plan,
                        backups: Vec::new(),
                        migrated_files: 0,
                        migrated_nodes: 0,
                        migrated_edges: 0,
                        pruned_legacy: true,
                    });
                }
                return Ok(MigrateOutcome::UpToDate);
            }

            if opts.check || opts.dry_run {
                return Ok(MigrateOutcome::Pending { plan });
            }

            return self.execute_panograph_upgrade(
                &pano_dir,
                manifest,
                toml_needs_upgrade,
                plan,
            );
        }

        // Case C: Only `.panograph/config.toml` needs schema_version upgrade.
        if toml_needs_upgrade {
            let plan = MigrationPlan {
                upgrade_class: UpgradeClass::AdditiveSqlite,
                dry_run: opts.dry_run || opts.check,
                actions: vec![
                    MigrationAction::BackupFile {
                        src: ".panograph/config.toml".to_string(),
                    },
                    MigrationAction::MigrateToml {
                        path: ".panograph/config.toml".to_string(),
                        from_ver: 0,
                        to_ver: CURRENT_TOML_SCHEMA_VERSION,
                    },
                ],
                touched_files: vec![".panograph/config.toml".to_string()],
                requires_backup: true,
            };
            if opts.check || opts.dry_run {
                return Ok(MigrateOutcome::Pending { plan });
            }
            let backup = upgrade_config_toml(&config_toml_path)?;
            return Ok(MigrateOutcome::Migrated {
                plan,
                backups: vec![backup],
                migrated_files: 0,
                migrated_nodes: 0,
                migrated_edges: 0,
                pruned_legacy: false,
            });
        }

        Ok(MigrateOutcome::UpToDate)
    }

    fn build_plan(&self, disk: &VersionEnvelope, dry_run: bool) -> Result<MigrationPlan> {
        let mut reg = MigrationRegistry::new();
        for step in &self.steps {
            reg.register(Box::new(StepMetaProxy {
                id: step.id(),
                source: step.source_version(),
                target: step.target_version(),
                description: step.description(),
                breaking: step.is_breaking(),
                touched: step.touched_files(),
            }));
        }
        Ok(reg.plan(disk, &self.current_env, dry_run)?)
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_legacy_migration(
        &self,
        repo_root: &Path,
        legacy_dir: &Path,
        legacy_db_path: &Path,
        pano_dir: &Path,
        toml_needs_upgrade: bool,
        prune_legacy: bool,
        plan: MigrationPlan,
        ro_opts: &RoOpenOptions,
    ) -> Result<MigrateOutcome> {
        fs::create_dir_all(pano_dir)?;
        let _lock = WriteLock::acquire(pano_dir)?;

        let mut backups = Vec::new();
        if toml_needs_upgrade {
            backups.push(upgrade_config_toml(&pano_dir.join("config.toml"))?);
        }

        // Open legacy `.codegraph/codegraph.db` strictly READ-ONLY (zero mutations in `.codegraph/`).
        let legacy = LegacyV18Store::open(legacy_db_path, ro_opts)?;
        let legacy_files = legacy.read_files()?;
        let legacy_nodes = legacy.read_nodes()?;
        let legacy_edges = legacy.read_edges()?;

        // Copy `.codegraphignore` -> `.panographignore` non-destructively if present.
        let legacy_ignore = repo_root.join(".codegraphignore");
        let pano_ignore = repo_root.join(".panographignore");
        if legacy_ignore.exists() && !pano_ignore.exists() {
            fs::copy(&legacy_ignore, &pano_ignore)?;
        }

        let db_path = pano_dir.join("panograph.db");
        if db_path.exists() {
            backups.push(backup_file_timestamped(&db_path)?);
        }
        let db = open_db_rw(&db_path)?;

        // Map legacy file paths to dense `FileId`s, normalizing and validating with `E302`.
        let mut file_id_map: HashMap<String, FileId> = HashMap::new();
        let mut next_file_id: u32 = 1;
        let now = unix_timestamp_secs();

        for lf in &legacy_files {
            let rel = normalize_legacy_path(&lf.path, repo_root)?;
            if file_id_map.contains_key(&rel) {
                continue;
            }
            let fid = FileId(next_file_id);
            next_file_id += 1;
            file_id_map.insert(rel.clone(), fid);

            let content_hash = blake3::hash(lf.content_hash.as_bytes()).as_bytes()[..16].to_vec();
            db.upsert_file(&FileRecord {
                file_id: fid,
                path: rel,
                pkg_id: PackageId::ROOT,
                content_hash,
                git_blob_oid: None,
                language: map_legacy_language(&lf.language),
                size: lf.size,
                modified_at: lf.modified_at,
                indexed_at: if lf.indexed_at > 0 { lf.indexed_at } else { now },
                node_count: 0,
                flags: 0,
                errors: None,
                scip_doc_hash: None,
            })?;
        }

        // Ensure every node's `file_path` exists in `files`.
        for ln in &legacy_nodes {
            let rel = normalize_legacy_path(&ln.file_path, repo_root)?;
            if !file_id_map.contains_key(&rel) {
                let fid = FileId(next_file_id);
                next_file_id += 1;
                file_id_map.insert(rel.clone(), fid);
                db.upsert_file(&FileRecord {
                    file_id: fid,
                    path: rel,
                    pkg_id: PackageId::ROOT,
                    content_hash: vec![0u8; 16],
                    git_blob_oid: None,
                    language: map_legacy_language(&ln.language),
                    size: 0,
                    modified_at: now,
                    indexed_at: now,
                    node_count: 0,
                    flags: 0,
                    errors: None,
                    scip_doc_hash: None,
                })?;
            }
        }

        // Allocate deterministic semantic-hash `NodeId`s for every legacy TEXT node.
        let mut allocator = NodeIdAllocator::new_base();
        let mut legacy_to_nid: HashMap<String, NodeId> = HashMap::with_capacity(legacy_nodes.len());

        for ln in &legacy_nodes {
            let rel = normalize_legacy_path(&ln.file_path, repo_root)?;
            let fid = file_id_map[&rel];
            let alloc = allocator.allocate(fid, ln.kind, &ln.qualified_name, 255);
            legacy_to_nid.insert(ln.legacy_id.clone(), alloc.id);

            let mut flags = 0u32;
            if ln.is_exported {
                flags |= crate::cg_format::NODE_FLAG_EXPORTED;
            }
            if ln.is_async {
                flags |= crate::cg_format::NODE_FLAG_ASYNC;
            }
            if ln.is_static {
                flags |= crate::cg_format::NODE_FLAG_STATIC;
            }

            db.upsert_node(&NodeRow {
                nid: alloc.id,
                semantic_hash: alloc.raw_hash128,
                file_id: fid,
                pkg_id: PackageId::ROOT,
                kind: ln.kind,
                language: map_legacy_language(&ln.language),
                flags,
                arity: 255,
                start_line: ln.start_line,
                end_line: ln.end_line,
                start_col: ln.start_col,
                end_col: ln.end_col,
                sig_hash: 0,
                name: ln.name.clone(),
                qualified_name: ln.qualified_name.clone(),
                docstring: ln.docstring.clone(),
                signature: ln.signature.clone(),
                decorators: None,
                type_params: None,
                return_type: None,
            })?;
        }

        let mut migrated_edges = 0usize;
        for le in &legacy_edges {
            let (Some(&src), Some(&dst)) = (
                legacy_to_nid.get(&le.source_legacy_id),
                legacy_to_nid.get(&le.target_legacy_id),
            ) else {
                continue;
            };
            let meta_id = if let Some(meta_json) = &le.metadata_json {
                Some(db.intern_edge_meta(&crate::db::EdgeMetaRecord {
                    metadata_json: meta_json.clone(),
                    synth_by: None,
                    registered_at: None,
                })?)
            } else {
                None
            };
            db.upsert_edge(&EdgeRow {
                src,
                dst,
                kind: le.kind,
                callsite_line: le.line,
                col: 0,
                flags: le.flags,
                meta_id,
                confidence: le.flags.provenance().default_confidence_u8(),
            })?;
            migrated_edges += 1;
        }

        let repo_fp_bytes = *blake3::hash(repo_root.to_string_lossy().as_bytes()).as_bytes();
        let repo_fp_hex = blake3::Hash::from_bytes(repo_fp_bytes).to_hex().to_string();
        let commit_oid = [0u8; 20];
        let commit_oid_hex = "0000000000000000000000000000000000000000".to_string();

        db.set_version_envelope(&self.current_env)?;
        db.set_metadata("repo_fingerprint", &repo_fp_hex)?;
        db.set_metadata("base_commit_oid", &commit_oid_hex)?;

        // Compile initial `graph.1.cg` snapshot and atomically publish `current.manifest`.
        let nonce = now as u64 ^ 0x5A5A_A5A5_1234_5678;
        let snap_input = db.export_snapshot_input(1, nonce, repo_fp_bytes, commit_oid)?;
        let snapshots_dir = pano_dir.join("snapshots");
        fs::create_dir_all(&snapshots_dir)?;
        let graph_path = snapshots_dir.join("graph.1.cg");
        CgSnapshotBuilder::write_atomic(&snap_input, &graph_path)?;

        let manifest = CurrentManifest {
            version_envelope: self.current_env.clone(),
            repo_fingerprint: repo_fp_hex,
            base_commit_oid: commit_oid_hex,
            epoch: 1,
            nonce,
            delta_seq: 0,
            db_wal_gen: 1,
        };
        manifest.write_atomic(&pano_dir.join(CURRENT_MANIFEST_FILE))?;

        // Verify migrated `.panograph/` before optional `--prune-legacy`.
        verify_panograph_integrity(pano_dir, &manifest)?;

        let mut pruned_legacy = false;
        if prune_legacy {
            // Drop legacy RO handle before removing `.codegraph/`.
            drop(legacy);
            if legacy_dir.exists() {
                fs::remove_dir_all(legacy_dir)?;
                pruned_legacy = true;
            }
        }

        Ok(MigrateOutcome::Migrated {
            plan,
            backups,
            migrated_files: file_id_map.len(),
            migrated_nodes: legacy_to_nid.len(),
            migrated_edges,
            pruned_legacy,
        })
    }

    fn execute_panograph_upgrade(
        &self,
        pano_dir: &Path,
        manifest: CurrentManifest,
        toml_needs_upgrade: bool,
        plan: MigrationPlan,
    ) -> Result<MigrateOutcome> {
        let _class = guard_write_access(&manifest.version_envelope, &self.current_env)?;
        let _lock = WriteLock::acquire(pano_dir)?;

        let mut backups = Vec::new();
        if toml_needs_upgrade {
            backups.push(upgrade_config_toml(&pano_dir.join("config.toml"))?);
        }

        let db_path = pano_dir.join("panograph.db");
        if plan.upgrade_class == UpgradeClass::AdditiveSqlite {
            if db_path.exists() {
                backups.push(backup_file_timestamped(&db_path)?);
            }
            let mut db = open_db_rw(&db_path)?;
            let mut cursor = manifest.version_envelope.db_schema_ver;
            while cursor < self.current_env.db_schema_ver {
                let step = self
                    .steps
                    .iter()
                    .find(|s| s.source_version() == cursor && s.target_version() > cursor)
                    .ok_or_else(|| {
                        StorageError::Migration(format!(
                            "missing SQLite migration step from v{cursor}"
                        ))
                    })?;
                let tx = db.conn_mut().transaction()?;
                step.apply(&tx)?;
                let now = unix_timestamp_secs();
                tx.execute(
                    "INSERT OR REPLACE INTO schema_versions (version, applied_at, description) VALUES (?1, ?2, ?3)",
                    params![i64::from(step.target_version()), now, step.description()],
                )?;
                tx.commit()?;
                cursor = step.target_version();
            }
            db.set_version_envelope(&self.current_env)?;
        }

        // Recompile `graph.<epoch+1>.cg` directly from `panograph.db` and flip manifest.
        let new_epoch = manifest.epoch.saturating_add(1);
        let new_nonce = manifest.nonce.wrapping_add(1) ^ 0x9E37_79B9_7F4A_7C15;
        let db = open_db_rw(&db_path)?;
        let repo_fp_bytes = decode_hex_32(&manifest.repo_fingerprint);
        let commit_oid_bytes = decode_hex_20(&manifest.base_commit_oid);
        let snap_input =
            db.export_snapshot_input(new_epoch, new_nonce, repo_fp_bytes, commit_oid_bytes)?;
        let snapshots_dir = pano_dir.join("snapshots");
        fs::create_dir_all(&snapshots_dir)?;
        let graph_path = snapshots_dir.join(format!("graph.{new_epoch}.cg"));
        CgSnapshotBuilder::write_atomic(&snap_input, &graph_path)?;

        let updated_manifest = CurrentManifest {
            version_envelope: self.current_env.clone(),
            repo_fingerprint: manifest.repo_fingerprint,
            base_commit_oid: manifest.base_commit_oid,
            epoch: new_epoch,
            nonce: new_nonce,
            delta_seq: 0,
            db_wal_gen: manifest.db_wal_gen.saturating_add(1),
        };
        updated_manifest.write_atomic(&pano_dir.join(CURRENT_MANIFEST_FILE))?;
        verify_panograph_integrity(pano_dir, &updated_manifest)?;

        Ok(MigrateOutcome::Migrated {
            plan,
            backups,
            migrated_files: snap_input.files.len(),
            migrated_nodes: snap_input.nodes.len(),
            migrated_edges: snap_input.edges.len(),
            pruned_legacy: false,
        })
    }
}

/// Create an automatic timestamped backup (`<path>.bak.<YYYYMMDDTHHMMSSZ>`) before modifying a file.
pub fn backup_file_timestamped(path: &Path) -> Result<PathBuf> {
    let ts = utc_compact_timestamp();
    let mut os = path.as_os_str().to_os_string();
    os.push(format!(".bak.{ts}"));
    let backup_path = PathBuf::from(os);
    fs::copy(path, &backup_path)?;
    Ok(backup_path)
}

fn upgrade_config_toml(path: &Path) -> Result<PathBuf> {
    let backup = backup_file_timestamped(path)?;
    let raw = fs::read_to_string(path)?;
    let mut val: toml::Value = toml::from_str(&raw)?;
    if let Some(table) = val.as_table_mut() {
        table.insert(
            "schema_version".to_string(),
            toml::Value::Integer(i64::from(CURRENT_TOML_SCHEMA_VERSION)),
        );
    }
    let updated = toml::to_string_pretty(&val)?;
    crate::cg_format::atomic_write_bytes(path, updated.as_bytes())?;
    Ok(backup)
}

fn verify_panograph_integrity(pano_dir: &Path, manifest: &CurrentManifest) -> Result<()> {
    let graph_path = pano_dir
        .join("snapshots")
        .join(manifest.base_graph_filename());
    let _snap = CgSnapshot::open(&graph_path)?;

    let db_path = pano_dir.join("panograph.db");
    let db = crate::db::open_db_ro(&db_path, &RoOpenOptions::default())?;
    if !db.integrity_check_ok()? {
        return Err(StorageError::Migration(
            "migrated panograph.db failed PRAGMA integrity_check".to_string(),
        ));
    }
    Ok(())
}

fn normalize_legacy_path(raw: &str, repo_root: &Path) -> Result<String> {
    let normalized = raw.replace('\\', "/");
    if validate_repo_rel_path(&normalized).is_ok() {
        return Ok(normalized);
    }
    // Attempt to strip `repo_root` prefix if a legacy DB stored absolute paths.
    let root_str = repo_root.to_string_lossy().replace('\\', "/");
    let root_trimmed = root_str.trim_end_matches('/');
    if let Some(stripped) = normalized
        .strip_prefix(root_trimmed)
        .and_then(|s| s.strip_prefix('/'))
    {
        validate_repo_rel_path(stripped)?;
        return Ok(stripped.to_string());
    }
    // Otherwise propagate canonical `E302` error.
    validate_repo_rel_path(&normalized)?;
    Ok(normalized)
}

fn map_legacy_language(lang: &str) -> u8 {
    match lang.to_ascii_lowercase().as_str() {
        "typescript" | "ts" | "tsx" => 1,
        "javascript" | "js" | "jsx" => 2,
        "rust" | "rs" => 3,
        "go" => 4,
        "python" | "py" => 5,
        "java" => 6,
        "c" => 7,
        "cpp" | "c++" => 8,
        "ruby" | "rb" => 9,
        "php" => 10,
        "csharp" | "c#" => 11,
        "swift" => 12,
        "kotlin" | "kt" => 13,
        _ => 0,
    }
}

fn decode_hex_32(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for i in 0..32 {
        if i * 2 + 1 < bytes.len()
            && let Ok(pair) = std::str::from_utf8(&bytes[i * 2..i * 2 + 2])
            && let Ok(v) = u8::from_str_radix(pair, 16)
        {
            out[i] = v;
        }
    }
    out
}

fn decode_hex_20(hex: &str) -> [u8; 20] {
    let mut out = [0u8; 20];
    let bytes = hex.as_bytes();
    for i in 0..20 {
        if i * 2 + 1 < bytes.len()
            && let Ok(pair) = std::str::from_utf8(&bytes[i * 2..i * 2 + 2])
            && let Ok(v) = u8::from_str_radix(pair, 16)
        {
            out[i] = v;
        }
    }
    out
}

fn utc_compact_timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Civil date conversion (Howard Hinnant's algorithm) -> YYYYMMDDTHHMMSSZ
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let h = sod / 3600;
    let m = (sod % 3600) / 60;
    let s = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if mo <= 2 { y + 1 } else { y };
    format!("{year:04}{mo:02}{d:02}T{h:02}{m:02}{s:02}Z")
}

struct StepMetaProxy {
    id: &'static str,
    source: u32,
    target: u32,
    description: &'static str,
    breaking: bool,
    touched: Vec<String>,
}

impl MigrationStep for StepMetaProxy {
    fn id(&self) -> &'static str {
        self.id
    }

    fn source_version(&self) -> u32 {
        self.source
    }

    fn target_version(&self) -> u32 {
        self.target
    }

    fn description(&self) -> &'static str {
        self.description
    }

    fn is_breaking(&self) -> bool {
        self.breaking
    }

    fn touched_files(&self) -> Vec<String> {
        self.touched.clone()
    }
}
