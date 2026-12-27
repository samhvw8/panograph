//! Bundled `rusqlite` SQLite store (`panograph.db`) with strict `0444`/`0555`
//! read-only fallback protocol and canonical repo-relative POSIX path enforcement.

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use pano_core::{
    ContractKind, EdgeFlags, EdgeKind, FileId, NodeId, NodeKind, PackageId, VersionEnvelope,
    validate_package_root_path, validate_repo_rel_path,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use xxhash_rust::xxh3::xxh3_64;

use crate::{DB_SCHEMA_VERSION, Result, StorageError};

/// Canonical `project_metadata` keys maintained by `panograph.db`.
pub const CANONICAL_META_KEYS: [&str; 5] = [
    "version_envelope",
    "ignore_fingerprint",
    "ignore_excluded_count",
    "repo_fingerprint",
    "base_commit_oid",
];

/// Complete canonical DDL for `panograph.db` (Schema v1).
pub const SCHEMA_V1_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_versions (
    version      INTEGER PRIMARY KEY,
    applied_at   INTEGER NOT NULL,
    description  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS project_metadata (
    key          TEXT PRIMARY KEY,
    value        TEXT NOT NULL,
    updated_at   INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS packages (
    pkg_id       INTEGER PRIMARY KEY,
    name         TEXT NOT NULL,
    root_path    TEXT NOT NULL UNIQUE,
    ecosystem    TEXT NOT NULL,
    manifest_rel TEXT NOT NULL DEFAULT '',
    flags        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS package_deps (
    from_pkg_id  INTEGER NOT NULL REFERENCES packages(pkg_id) ON DELETE CASCADE,
    to_pkg_id    INTEGER NOT NULL REFERENCES packages(pkg_id) ON DELETE CASCADE,
    dep_kind     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (from_pkg_id, to_pkg_id, dep_kind)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS files (
    file_id      INTEGER PRIMARY KEY,
    path         TEXT NOT NULL UNIQUE,
    pkg_id       INTEGER NOT NULL DEFAULT 0 REFERENCES packages(pkg_id),
    content_hash BLOB NOT NULL,
    git_blob_oid BLOB,
    language     INTEGER NOT NULL,
    size         INTEGER NOT NULL,
    modified_at  INTEGER NOT NULL,
    indexed_at   INTEGER NOT NULL,
    node_count   INTEGER NOT NULL DEFAULT 0,
    flags        INTEGER NOT NULL DEFAULT 0,
    errors       TEXT,
    scip_doc_hash TEXT
);

CREATE INDEX IF NOT EXISTS idx_files_pkg       ON files(pkg_id);
CREATE INDEX IF NOT EXISTS idx_files_lang      ON files(language);
CREATE INDEX IF NOT EXISTS idx_files_flags_gen ON files(file_id) WHERE (flags & 1) != 0;

CREATE TABLE IF NOT EXISTS nodes (
    nid            INTEGER PRIMARY KEY,
    semantic_hash  BLOB NOT NULL CHECK(length(semantic_hash) = 16),
    file_id        INTEGER NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
    pkg_id         INTEGER NOT NULL,
    kind           INTEGER NOT NULL,
    language       INTEGER NOT NULL DEFAULT 0,
    flags          INTEGER NOT NULL DEFAULT 0,
    arity          INTEGER NOT NULL DEFAULT 255,
    start_line     INTEGER NOT NULL,
    end_line       INTEGER NOT NULL,
    start_col      INTEGER NOT NULL DEFAULT 0,
    end_col        INTEGER NOT NULL DEFAULT 0,
    sig_hash       INTEGER NOT NULL DEFAULT 0,
    name           TEXT NOT NULL,
    qualified_name TEXT NOT NULL,
    docstring      TEXT,
    signature      TEXT,
    decorators     TEXT,
    type_params    TEXT,
    return_type    TEXT,
    updated_at     INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_nodes_file_line  ON nodes(file_id, start_line);
CREATE INDEX IF NOT EXISTS idx_nodes_name_lower ON nodes(lower(name));
CREATE INDEX IF NOT EXISTS idx_nodes_qname      ON nodes(qualified_name);
CREATE INDEX IF NOT EXISTS idx_nodes_kind_pkg   ON nodes(kind, pkg_id, file_id);

CREATE TABLE IF NOT EXISTS nid_collisions (
    raw_hash128    BLOB PRIMARY KEY CHECK(length(raw_hash128) = 16),
    nid            INTEGER NOT NULL UNIQUE REFERENCES nodes(nid) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS edge_meta (
    meta_id        INTEGER PRIMARY KEY,
    payload_hash   INTEGER NOT NULL UNIQUE,
    metadata_json  TEXT NOT NULL,
    synth_by       TEXT,
    registered_at  INTEGER REFERENCES files(file_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_edge_meta_reg ON edge_meta(registered_at) WHERE registered_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS edges (
    src            INTEGER NOT NULL REFERENCES nodes(nid) ON DELETE CASCADE,
    dst            INTEGER NOT NULL REFERENCES nodes(nid) ON DELETE CASCADE,
    kind           INTEGER NOT NULL,
    callsite_line  INTEGER NOT NULL DEFAULT 0,
    col            INTEGER NOT NULL DEFAULT 0,
    flags          INTEGER NOT NULL DEFAULT 0,
    meta_id        INTEGER REFERENCES edge_meta(meta_id),
    confidence     INTEGER NOT NULL DEFAULT 100,
    PRIMARY KEY (src, dst, kind, callsite_line)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_edges_dst_kind  ON edges(dst, kind, src);
CREATE INDEX IF NOT EXISTS idx_edges_kind_rare ON edges(kind) WHERE kind NOT IN (0, 1);
CREATE INDEX IF NOT EXISTS idx_edges_meta      ON edges(meta_id) WHERE meta_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS contracts (
    contract_pk    INTEGER PRIMARY KEY,
    file_id        INTEGER NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
    contract_type  INTEGER NOT NULL,
    key            TEXT NOT NULL,
    role           INTEGER NOT NULL,
    seq_order      INTEGER,
    line           INTEGER NOT NULL,
    pkg_id         INTEGER NOT NULL DEFAULT 0,
    nid            INTEGER REFERENCES nodes(nid) ON DELETE SET NULL,
    confidence     INTEGER NOT NULL DEFAULT 100,
    flags          INTEGER NOT NULL DEFAULT 0,
    source_tag     TEXT,
    meta_json      TEXT
);

CREATE INDEX IF NOT EXISTS idx_contracts_key_role ON contracts(key, role);
CREATE INDEX IF NOT EXISTS idx_contracts_type     ON contracts(contract_type, key);
CREATE INDEX IF NOT EXISTS idx_contracts_file     ON contracts(file_id);
CREATE INDEX IF NOT EXISTS idx_contracts_nid      ON contracts(nid) WHERE nid IS NOT NULL;

CREATE TABLE IF NOT EXISTS unresolved_refs (
    ref_id         INTEGER PRIMARY KEY,
    from_nid       INTEGER NOT NULL REFERENCES nodes(nid) ON DELETE CASCADE,
    file_id        INTEGER NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
    language       INTEGER NOT NULL DEFAULT 0,
    reference_kind INTEGER NOT NULL,
    line           INTEGER NOT NULL,
    col            INTEGER NOT NULL DEFAULT 0,
    status         INTEGER NOT NULL DEFAULT 0,
    reference_name TEXT NOT NULL,
    name_tail      TEXT NOT NULL DEFAULT '',
    candidates     TEXT
);

CREATE INDEX IF NOT EXISTS idx_unres_file         ON unresolved_refs(file_id);
CREATE INDEX IF NOT EXISTS idx_unres_from         ON unresolved_refs(from_nid);
CREATE INDEX IF NOT EXISTS idx_unres_pending      ON unresolved_refs(status) WHERE status = 0;
CREATE INDEX IF NOT EXISTS idx_unres_failed_tail  ON unresolved_refs(name_tail) WHERE status = 1;
CREATE INDEX IF NOT EXISTS idx_unres_failed_imp_t ON unresolved_refs(reference_kind, name_tail)
    WHERE status = 1 AND reference_kind = 2;
CREATE INDEX IF NOT EXISTS idx_unres_failed_mod   ON unresolved_refs(status, reference_name)
    WHERE status = 1 AND name_tail GLOB 'module:*';

CREATE TABLE IF NOT EXISTS observed_edges (
    src_nid        INTEGER NOT NULL REFERENCES nodes(nid) ON DELETE CASCADE,
    dst_nid        INTEGER NOT NULL REFERENCES nodes(nid) ON DELETE CASCADE,
    source_kind    INTEGER NOT NULL,
    test_nid       INTEGER NOT NULL DEFAULT 0,
    hit_count      INTEGER NOT NULL DEFAULT 1,
    confidence     INTEGER NOT NULL DEFAULT 95,
    observed_at    INTEGER NOT NULL,
    artifact_hash  BLOB NOT NULL,
    PRIMARY KEY (src_nid, dst_nid, source_kind, test_nid)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_obs_dst  ON observed_edges(dst_nid, source_kind);
CREATE INDEX IF NOT EXISTS idx_obs_test ON observed_edges(test_nid) WHERE test_nid != 0;

CREATE TABLE IF NOT EXISTS object_members (
    owner_nid      INTEGER PRIMARY KEY REFERENCES nodes(nid) ON DELETE CASCADE,
    lines          TEXT NOT NULL,
    names          TEXT NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS nodes_fts USING fts5(
    name, qualified_name, docstring, signature,
    content='nodes', content_rowid='nid', tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS nodes_ai AFTER INSERT ON nodes BEGIN
    INSERT INTO nodes_fts(rowid, name, qualified_name, docstring, signature)
    VALUES (NEW.nid, NEW.name, NEW.qualified_name, NEW.docstring, NEW.signature);
END;
CREATE TRIGGER IF NOT EXISTS nodes_ad AFTER DELETE ON nodes BEGIN
    INSERT INTO nodes_fts(nodes_fts, rowid, name, qualified_name, docstring, signature)
    VALUES ('delete', OLD.nid, OLD.name, OLD.qualified_name, OLD.docstring, OLD.signature);
END;
CREATE TRIGGER IF NOT EXISTS nodes_au AFTER UPDATE ON nodes BEGIN
    INSERT INTO nodes_fts(nodes_fts, rowid, name, qualified_name, docstring, signature)
    VALUES ('delete', OLD.nid, OLD.name, OLD.qualified_name, OLD.docstring, OLD.signature);
    INSERT INTO nodes_fts(rowid, name, qualified_name, docstring, signature)
    VALUES (NEW.nid, NEW.name, NEW.qualified_name, NEW.docstring, NEW.signature);
END;

CREATE VIRTUAL TABLE IF NOT EXISTS object_members_fts USING fts5(
    names, content='object_members', content_rowid='owner_nid',
    detail=none, columnsize=0
);

CREATE TRIGGER IF NOT EXISTS object_members_ai AFTER INSERT ON object_members BEGIN
    INSERT INTO object_members_fts(rowid, names) VALUES (NEW.owner_nid, NEW.names);
END;
CREATE TRIGGER IF NOT EXISTS object_members_ad AFTER DELETE ON object_members BEGIN
    INSERT INTO object_members_fts(object_members_fts, rowid, names)
    VALUES ('delete', OLD.owner_nid, OLD.names);
END;

CREATE VIRTUAL TABLE IF NOT EXISTS file_content_fts USING fts5(
    file_path UNINDEXED, imports, split_names, body_tokens, literals,
    tokenize='unicode61'
);

CREATE TABLE IF NOT EXISTS synthesis_inputs (
    file_id        INTEGER PRIMARY KEY REFERENCES files(file_id) ON DELETE CASCADE,
    pass_mask      INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS file_edge_stats (
    file_id        INTEGER PRIMARY KEY REFERENCES files(file_id) ON DELETE CASCADE,
    infile_count   INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS scip_defs (
    file_id        INTEGER NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
    symbol_full    TEXT NOT NULL,
    nid            INTEGER NOT NULL REFERENCES nodes(nid) ON DELETE CASCADE,
    kind           INTEGER
);
CREATE INDEX IF NOT EXISTS idx_scip_defs_file ON scip_defs(file_id);

CREATE TABLE IF NOT EXISTS scip_ext_refs (
    file_id        INTEGER NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
    symbol_full    TEXT NOT NULL,
    nid            INTEGER NOT NULL REFERENCES nodes(nid) ON DELETE CASCADE,
    edge_kind      INTEGER NOT NULL,
    first_line     INTEGER,
    occ_count      INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_scip_ext_refs_file ON scip_ext_refs(file_id);

CREATE TABLE IF NOT EXISTS file_surfaces (
    file_id        INTEGER PRIMARY KEY REFERENCES files(file_id) ON DELETE CASCADE,
    surface_blob   BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS file_deps (
    dep_hash       INTEGER NOT NULL,
    file_id        INTEGER NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
    PRIMARY KEY (dep_hash, file_id)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_file_deps_file ON file_deps(file_id);

CREATE TABLE IF NOT EXISTS file_bm25_stats (
    file_id        INTEGER PRIMARY KEY REFERENCES files(file_id) ON DELETE CASCADE,
    len_path       INTEGER NOT NULL DEFAULT 0,
    len_symbol     INTEGER NOT NULL DEFAULT 0,
    len_sigdoc     INTEGER NOT NULL DEFAULT 0,
    len_content    INTEGER NOT NULL DEFAULT 0,
    file_kind      INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE VIRTUAL TABLE IF NOT EXISTS file_content_vocab USING fts5vocab(file_content_fts, row);
"#;

/// How a SQLite connection was opened under the `0444`/`0555` fallback protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbOpenMode {
    /// Opened read-write with WAL + foreign keys enabled.
    ReadWrite,
    /// Opened read-only directly against a writable directory (WAL readable normally).
    ReadOnlyDirect,
    /// Opened read-only with `immutable=1` (non-writable dir AND `-wal` absent or 0 bytes).
    ReadOnlyImmutable,
    /// Opened read-only from an isolated checkpointed copy in `cache_path`
    /// (non-writable dir AND non-empty `-wal`), leaving source files 100% untouched.
    ReadOnlyCheckpointedCache { cache_path: PathBuf },
}

/// Options controlling the `0444`/`0555` read-only fallback cache directory.
#[derive(Debug, Clone, Default)]
pub struct RoOpenOptions {
    /// Optional explicit cache root. When `None`, resolves
    /// `$XDG_CACHE_HOME/panograph/ro-cache/<hash>/` (or `$HOME/.cache/...`).
    pub ro_cache_dir: Option<PathBuf>,
}

/// Wrapper around a `rusqlite::Connection` with schema management and validated CRUD.
pub struct PanoDb {
    conn: Connection,
    mode: DbOpenMode,
    source_path: PathBuf,
}

impl PanoDb {
    /// Access the underlying `rusqlite::Connection`.
    #[must_use]
    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Mutable access to the underlying `rusqlite::Connection` (for transactions).
    pub fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    /// Open mode chosen by `open_db_rw` or `open_db_ro`.
    #[must_use]
    pub fn open_mode(&self) -> &DbOpenMode {
        &self.mode
    }

    /// Original database path requested by the caller.
    #[must_use]
    pub fn source_path(&self) -> &Path {
        &self.source_path
    }

    /// Current highest `schema_versions.version`, or `0` if empty.
    pub fn schema_version(&self) -> Result<u32> {
        let ver: Option<i64> = self
            .conn
            .query_row("SELECT MAX(version) FROM schema_versions", [], |r| r.get(0))
            .optional()?
            .flatten();
        Ok(ver.and_then(|v| u32::try_from(v).ok()).unwrap_or(0))
    }

    /// Read a `project_metadata` value by key.
    pub fn get_metadata(&self, key: &str) -> Result<Option<String>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT value FROM project_metadata WHERE key = ?1")?;
        let val = stmt.query_row(params![key], |r| r.get(0)).optional()?;
        Ok(val)
    }

    /// Upsert a `project_metadata` key/value pair.
    pub fn set_metadata(&self, key: &str, value: &str) -> Result<()> {
        let now = unix_timestamp_secs();
        let mut stmt = self.conn.prepare_cached(
            "INSERT INTO project_metadata (key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        )?;
        stmt.execute(params![key, value, now])?;
        Ok(())
    }

    /// Prepare a brand-new `panograph.db` for high-throughput bulk indexing:
    /// suspends per-row `nodes_ai` FTS5 trigger and defers fsync until [`Self::finish_bulk_load`].
    /// Crash safety is preserved because `current.manifest` is only flipped atomically after
    /// [`Self::finish_bulk_load`] completes.
    pub fn begin_bulk_load(&self) -> Result<()> {
        self.conn.execute_batch(
            "PRAGMA synchronous = OFF;
             PRAGMA foreign_keys = OFF;
             DROP TRIGGER IF EXISTS nodes_ai;",
        )?;
        Ok(())
    }

    /// Finish bulk indexing: rebuild `nodes_fts` in one bulk pass, restore the `nodes_ai` trigger,
    /// and re-enable `PRAGMA foreign_keys = ON` and `PRAGMA synchronous = NORMAL`.
    pub fn finish_bulk_load(&self) -> Result<()> {
        self.conn.execute_batch(
            "INSERT INTO nodes_fts(nodes_fts) VALUES('rebuild');
             CREATE TRIGGER IF NOT EXISTS nodes_ai AFTER INSERT ON nodes BEGIN
                 INSERT INTO nodes_fts(rowid, name, qualified_name, docstring, signature)
                 VALUES (NEW.nid, NEW.name, NEW.qualified_name, NEW.docstring, NEW.signature);
             END;
             PRAGMA foreign_keys = ON;
             PRAGMA synchronous = NORMAL;",
        )?;
        Ok(())
    }

    /// Upsert the serialized [`VersionEnvelope`] in `project_metadata['version_envelope']`.
    pub fn set_version_envelope(&self, env: &VersionEnvelope) -> Result<()> {
        let json = serde_json::to_string(env)?;
        self.set_metadata("version_envelope", &json)
    }

    /// Read the persisted [`VersionEnvelope`] from `project_metadata['version_envelope']`.
    pub fn get_version_envelope(&self) -> Result<Option<VersionEnvelope>> {
        match self.get_metadata("version_envelope")? {
            Some(raw) => Ok(Some(serde_json::from_str(&raw)?)),
            None => Ok(None),
        }
    }

    /// Insert or replace a package record after validating `root_path` and `manifest_rel`.
    pub fn upsert_package(&self, pkg: &PackageRecord) -> Result<()> {
        validate_package_root_path(&pkg.root_path)?;
        if !pkg.manifest_rel.is_empty() {
            validate_repo_rel_path(&pkg.manifest_rel)?;
        }
        let mut stmt = self.conn.prepare_cached(
            "INSERT INTO packages (pkg_id, name, root_path, ecosystem, manifest_rel, flags)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(pkg_id) DO UPDATE SET
               name = excluded.name,
               root_path = excluded.root_path,
               ecosystem = excluded.ecosystem,
               manifest_rel = excluded.manifest_rel,
               flags = excluded.flags",
        )?;
        stmt.execute(params![
            i64::from(pkg.pkg_id.raw()),
            pkg.name,
            pkg.root_path,
            pkg.ecosystem,
            pkg.manifest_rel,
            i64::from(pkg.flags),
        ])?;
        Ok(())
    }

    /// Insert or replace a tracked file after strictly validating `path` (`E302`).
    pub fn upsert_file(&self, file: &FileRecord) -> Result<()> {
        validate_repo_rel_path(&file.path)?;
        let mut stmt = self.conn.prepare_cached(
            "INSERT INTO files (
                file_id, path, pkg_id, content_hash, git_blob_oid, language, size,
                modified_at, indexed_at, node_count, flags, errors, scip_doc_hash
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(file_id) DO UPDATE SET
                path = excluded.path,
                pkg_id = excluded.pkg_id,
                content_hash = excluded.content_hash,
                git_blob_oid = excluded.git_blob_oid,
                language = excluded.language,
                size = excluded.size,
                modified_at = excluded.modified_at,
                indexed_at = excluded.indexed_at,
                node_count = excluded.node_count,
                flags = excluded.flags,
                errors = excluded.errors,
                scip_doc_hash = excluded.scip_doc_hash",
        )?;
        stmt.execute(params![
            i64::from(file.file_id.raw()),
            file.path,
            i64::from(file.pkg_id.raw()),
            file.content_hash.as_slice(),
            file.git_blob_oid.as_deref(),
            i64::from(file.language),
            file.size,
            file.modified_at,
            file.indexed_at,
            i64::from(file.node_count),
            i64::from(file.flags),
            file.errors,
            file.scip_doc_hash,
        ])?;
        Ok(())
    }

    /// Insert or replace a symbol node row.
    pub fn upsert_node(&self, node: &NodeRow) -> Result<()> {
        let now = unix_timestamp_secs();
        let mut stmt = self.conn.prepare_cached(
            "INSERT INTO nodes (
                nid, semantic_hash, file_id, pkg_id, kind, language, flags, arity,
                start_line, end_line, start_col, end_col, sig_hash,
                name, qualified_name, docstring, signature, decorators, type_params, return_type, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)
             ON CONFLICT(nid) DO UPDATE SET
                semantic_hash = excluded.semantic_hash,
                file_id = excluded.file_id,
                pkg_id = excluded.pkg_id,
                kind = excluded.kind,
                language = excluded.language,
                flags = excluded.flags,
                arity = excluded.arity,
                start_line = excluded.start_line,
                end_line = excluded.end_line,
                start_col = excluded.start_col,
                end_col = excluded.end_col,
                sig_hash = excluded.sig_hash,
                name = excluded.name,
                qualified_name = excluded.qualified_name,
                docstring = excluded.docstring,
                signature = excluded.signature,
                decorators = excluded.decorators,
                type_params = excluded.type_params,
                return_type = excluded.return_type,
                updated_at = excluded.updated_at",
        )?;
        stmt.execute(params![
            i64::from(node.nid.raw()),
            node.semantic_hash.as_slice(),
            i64::from(node.file_id.raw()),
            i64::from(node.pkg_id.raw()),
            i64::from(node.kind as u8),
            i64::from(node.language),
            i64::from(node.flags),
            i64::from(node.arity),
            i64::from(node.start_line),
            i64::from(node.end_line),
            i64::from(node.start_col),
            i64::from(node.end_col),
            node.sig_hash as i64,
            node.name,
            node.qualified_name,
            node.docstring,
            node.signature,
            node.decorators,
            node.type_params,
            node.return_type,
            now,
        ])?;
        Ok(())
    }

    /// Intern an edge metadata payload and return its `meta_id`.
    ///
    /// Hashes `metadata_json`, `synth_by`, and `registered_at` together so edges sharing the same
    /// contract key from different source files never alias one `registered_at` row.
    pub fn intern_edge_meta(&self, meta: &EdgeMetaRecord) -> Result<i64> {
        let mut key_bytes = Vec::with_capacity(meta.metadata_json.len() + 32);
        key_bytes.extend_from_slice(meta.metadata_json.as_bytes());
        key_bytes.push(0);
        if let Some(synth) = &meta.synth_by {
            key_bytes.extend_from_slice(synth.as_bytes());
        }
        key_bytes.push(0);
        match meta.registered_at {
            Some(fid) => {
                key_bytes.push(1);
                key_bytes.extend_from_slice(&fid.raw().to_le_bytes());
            }
            None => key_bytes.push(0),
        }
        let hash = xxh3_64(&key_bytes) as i64;
        {
            let mut sel = self.conn.prepare_cached(
                "SELECT meta_id, registered_at FROM edge_meta WHERE payload_hash = ?1",
            )?;
            if let Some((existing_id, existing_reg)) = sel
                .query_row(params![hash], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, Option<i64>>(1)?))
                })
                .optional()?
            {
                if let Some(fid) = meta.registered_at
                    && existing_reg != Some(i64::from(fid.raw()))
                {
                    let mut upd = self.conn.prepare_cached(
                        "UPDATE edge_meta SET registered_at = ?1 WHERE meta_id = ?2",
                    )?;
                    upd.execute(params![i64::from(fid.raw()), existing_id])?;
                }
                return Ok(existing_id);
            }
        }
        let mut ins = self.conn.prepare_cached(
            "INSERT INTO edge_meta (payload_hash, metadata_json, synth_by, registered_at)
             VALUES (?1, ?2, ?3, ?4)",
        )?;
        ins.execute(params![
            hash,
            meta.metadata_json,
            meta.synth_by,
            meta.registered_at.map(|f| i64::from(f.raw())),
        ])?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Insert or replace a directed graph edge.
    pub fn upsert_edge(&self, edge: &EdgeRow) -> Result<()> {
        let conf = if edge.confidence == 0 {
            edge.flags.provenance().default_confidence_u8()
        } else {
            edge.confidence.min(100)
        };
        let mut stmt = self.conn.prepare_cached(
            "INSERT INTO edges (src, dst, kind, callsite_line, col, flags, meta_id, confidence)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(src, dst, kind, callsite_line) DO UPDATE SET
                col = excluded.col,
                flags = excluded.flags,
                meta_id = excluded.meta_id,
                confidence = excluded.confidence",
        )?;
        stmt.execute(params![
            i64::from(edge.src.raw()),
            i64::from(edge.dst.raw()),
            i64::from(edge.kind as u8),
            i64::from(edge.callsite_line),
            i64::from(edge.col),
            i64::from(edge.flags.bits()),
            edge.meta_id,
            i64::from(conf),
        ])?;
        Ok(())
    }

    /// Insert a persisted cross-boundary contract row.
    pub fn insert_contract(&self, c: &ContractRecord) -> Result<i64> {
        let mut stmt = self.conn.prepare_cached(
            "INSERT INTO contracts (
                file_id, contract_type, key, role, seq_order, line,
                pkg_id, nid, confidence, flags, source_tag, meta_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )?;
        stmt.execute(params![
            i64::from(c.file_id.raw()),
            i64::from(c.contract_type as u8),
            c.key,
            i64::from(c.role),
            c.seq_order,
            i64::from(c.line),
            i64::from(c.pkg_id.raw()),
            c.nid.map(|n| i64::from(n.raw())),
            i64::from(c.confidence),
            i64::from(c.flags),
            c.source_tag,
            c.meta_json,
        ])?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Insert an unresolved reference row.
    pub fn insert_unresolved_ref(&self, r: &UnresolvedRefRecord) -> Result<i64> {
        let mut stmt = self.conn.prepare_cached(
            "INSERT INTO unresolved_refs (
                from_nid, file_id, language, reference_kind, line, col,
                status, reference_name, name_tail, candidates
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )?;
        stmt.execute(params![
            i64::from(r.from_nid.raw()),
            i64::from(r.file_id.raw()),
            i64::from(r.language),
            i64::from(r.reference_kind),
            i64::from(r.line),
            i64::from(r.col),
            i64::from(r.status),
            r.reference_name,
            r.name_tail,
            r.candidates,
        ])?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Upsert a passive runtime/test observed edge.
    pub fn upsert_observed_edge(&self, e: &ObservedEdgeRecord) -> Result<()> {
        let mut stmt = self.conn.prepare_cached(
            "INSERT INTO observed_edges (
                src_nid, dst_nid, source_kind, test_nid, hit_count, confidence, observed_at, artifact_hash
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(src_nid, dst_nid, source_kind, test_nid) DO UPDATE SET
                hit_count = excluded.hit_count,
                confidence = excluded.confidence,
                observed_at = excluded.observed_at,
                artifact_hash = excluded.artifact_hash",
        )?;
        stmt.execute(params![
            i64::from(e.src_nid.raw()),
            i64::from(e.dst_nid.raw()),
            i64::from(e.source_kind),
            i64::from(e.test_nid),
            i64::from(e.hit_count),
            i64::from(e.confidence),
            e.observed_at,
            e.artifact_hash.as_slice(),
        ])?;
        Ok(())
    }

    /// Index per-file enriched content & literals into `file_content_fts` (validating `file_path` with `E302`).
    pub fn insert_file_content_fts(
        &self,
        file_path: &str,
        imports: &str,
        split_names: &str,
        body_tokens: &str,
        literals: &str,
    ) -> Result<()> {
        validate_repo_rel_path(file_path)?;
        let mut stmt = self.conn.prepare_cached(
            "INSERT INTO file_content_fts (file_path, imports, split_names, body_tokens, literals)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        stmt.execute(params![file_path, imports, split_names, body_tokens, literals])?;
        Ok(())
    }

    /// Index per-file enriched content & literals keyed by `rowid = file_id` for O(1) incremental
    /// delete/replace (`DELETE FROM file_content_fts WHERE rowid = ?1`) without full FTS scans.
    pub fn insert_file_content_fts_with_id(
        &self,
        file_id: FileId,
        file_path: &str,
        imports: &str,
        split_names: &str,
        body_tokens: &str,
        literals: &str,
    ) -> Result<()> {
        validate_repo_rel_path(file_path)?;
        let mut stmt = self.conn.prepare_cached(
            "INSERT OR REPLACE INTO file_content_fts (rowid, file_path, imports, split_names, body_tokens, literals)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        stmt.execute(params![
            i64::from(file_id.raw()),
            file_path,
            imports,
            split_names,
            body_tokens,
            literals
        ])?;
        Ok(())
    }

    /// O(1) delete of a single file's `file_content_fts` row by `rowid = file_id`.
    pub fn delete_file_content_fts_by_id(&self, file_id: FileId) -> Result<()> {
        let mut stmt = self
            .conn
            .prepare_cached("DELETE FROM file_content_fts WHERE rowid = ?1")?;
        stmt.execute(params![i64::from(file_id.raw())])?;
        Ok(())
    }

    /// Search `nodes_fts` returning matching `NodeId`s ordered by BM25 rank with deterministic
    /// path/line/name tie-breaking (independent of `NodeId` / Bit-31 overlay rowid ordering).
    pub fn search_nodes_fts(&self, query: &str, limit: usize) -> Result<Vec<NodeId>> {
        let mut stmt = self.conn.prepare(
            "SELECT n.nid FROM nodes_fts
             JOIN nodes n ON n.nid = nodes_fts.rowid
             JOIN files f ON f.file_id = n.file_id
             WHERE nodes_fts MATCH ?1
             ORDER BY ROUND(bm25(nodes_fts), 6) ASC, f.path ASC, n.start_line ASC, n.qualified_name ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![query, limit as i64], |r| r.get::<_, i64>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let raw = row?;
            if let Ok(nid) = u32::try_from(raw) {
                out.push(NodeId(nid));
            }
        }
        Ok(out)
    }

    /// Copy this database into a fresh single-file temporary SQLite database at `dst_path`
    /// without mutating the source database (even if the source directory is `0444`/`0555`).
    pub fn clone_to_temp_single_file(&self, dst_path: &Path) -> Result<PanoDb> {
        let dst_wal = PathBuf::from(format!("{}-wal", dst_path.display()));
        let dst_shm = PathBuf::from(format!("{}-shm", dst_path.display()));
        for p in [dst_path, &dst_wal, &dst_shm] {
            if p.exists() {
                let _ = fs::remove_file(p);
            }
        }
        let src_db = match &self.mode {
            DbOpenMode::ReadOnlyCheckpointedCache { cache_path } => cache_path.as_path(),
            _ => self.source_path.as_path(),
        };
        fs::copy(src_db, dst_path)?;
        let src_wal = PathBuf::from(format!("{}-wal", src_db.display()));
        if src_wal.exists() && fs::metadata(&src_wal).map(|m| m.len()).unwrap_or(0) > 0 {
            fs::copy(&src_wal, &dst_wal)?;
            let src_shm = PathBuf::from(format!("{}-shm", src_db.display()));
            if src_shm.exists() {
                let _ = fs::copy(&src_shm, &dst_shm);
            }
        }
        let dst_conn = Connection::open(dst_path)?;
        dst_conn.execute_batch(
            "PRAGMA wal_checkpoint(TRUNCATE);
             PRAGMA journal_mode = MEMORY;
             PRAGMA synchronous = OFF;
             PRAGMA foreign_keys = OFF;",
        )?;
        let _ = fs::remove_file(&dst_wal);
        let _ = fs::remove_file(&dst_shm);
        Ok(PanoDb {
            conn: dst_conn,
            mode: DbOpenMode::ReadWrite,
            source_path: dst_path.to_path_buf(),
        })
    }

    /// Validate that every stored path across `packages` and `files` obeys the POSIX `E302` portability invariant.
    pub fn validate_all_portable_paths(&self) -> Result<()> {
        {
            let mut stmt = self
                .conn
                .prepare("SELECT root_path, manifest_rel FROM packages")?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (root_path, manifest_rel) = row?;
                validate_package_root_path(&root_path)?;
                if !manifest_rel.is_empty() {
                    validate_repo_rel_path(&manifest_rel)?;
                }
            }
        }
        {
            let mut stmt = self.conn.prepare("SELECT path FROM files")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            for row in rows {
                let p = row?;
                validate_repo_rel_path(&p)?;
            }
        }
        Ok(())
    }

    /// Run `PRAGMA integrity_check` and return `true` iff SQLite reports `"ok"`.
    pub fn integrity_check_ok(&self) -> Result<bool> {
        let res: String = self
            .conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        Ok(res.eq_ignore_ascii_case("ok"))
    }

    /// Export all rows needed to compile a `graph.cg` snapshot directly from `panograph.db` (zero re-parse).
    pub fn export_snapshot_input(
        &self,
        epoch: u64,
        nonce: u64,
        repo_fingerprint: [u8; 32],
        base_commit_oid: [u8; 20],
    ) -> Result<crate::SnapshotBuildInput> {
        self.validate_all_portable_paths()?;

        let mut files = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT file_id, path FROM files ORDER BY file_id ASC")?;
            let rows = stmt.query_map([], |r| {
                Ok((FileId(r.get::<_, u32>(0)?), r.get::<_, String>(1)?))
            })?;
            for row in rows {
                files.push(row?);
            }
        }

        let pkg_count: u32 = self
            .conn
            .query_row("SELECT COUNT(*) FROM packages", [], |r| r.get(0))?;

        let mut nodes = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT nid, file_id, pkg_id, kind, language, flags, arity, start_line, end_line, name, qualified_name
                 FROM nodes ORDER BY nid ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                let kind_u8 = r.get::<_, u8>(3)?;
                let kind = NodeKind::from_u8(kind_u8).unwrap_or(NodeKind::Function);
                Ok(crate::NodeRecord {
                    nid: NodeId(r.get::<_, u32>(0)?),
                    file_id: FileId(r.get::<_, u32>(1)?),
                    pkg_id: PackageId(r.get::<_, u32>(2)?),
                    kind,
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
                nodes.push(row?);
            }
        }

        let mut edges = Vec::new();
        {
            let has_conf_col: bool = self
                .conn
                .prepare("PRAGMA table_info(edges)")
                .and_then(|mut s| {
                    let mut rows = s.query([])?;
                    while let Some(r) = rows.next()? {
                        let col_name: String = r.get(1)?;
                        if col_name == "confidence" {
                            return Ok(true);
                        }
                    }
                    Ok(false)
                })
                .unwrap_or(false);
            if has_conf_col {
                let mut stmt = self.conn.prepare(
                    "SELECT src, dst, kind, callsite_line, flags, confidence FROM edges ORDER BY src ASC, dst ASC, kind ASC, callsite_line ASC",
                )?;
                let rows = stmt.query_map([], |r| {
                    let kind_u8 = r.get::<_, u8>(2)?;
                    let kind = EdgeKind::from_u8(kind_u8).unwrap_or(EdgeKind::References);
                    let flags = EdgeFlags::from_bits_truncate(r.get::<_, u16>(4)?);
                    let raw_conf: u8 = r.get::<_, u8>(5).unwrap_or(0);
                    let confidence = if raw_conf == 0 {
                        flags.provenance().default_confidence_u8()
                    } else {
                        raw_conf.min(100)
                    };
                    Ok(crate::CsrEdgeInput {
                        src: NodeId(r.get::<_, u32>(0)?),
                        dst: NodeId(r.get::<_, u32>(1)?),
                        kind,
                        flags,
                        callsite_line: r.get::<_, u32>(3)?,
                        confidence,
                    })
                })?;
                for row in rows {
                    edges.push(row?);
                }
            } else {
                let mut stmt = self.conn.prepare(
                    "SELECT src, dst, kind, callsite_line, flags FROM edges ORDER BY src ASC, dst ASC, kind ASC, callsite_line ASC",
                )?;
                let rows = stmt.query_map([], |r| {
                    let kind_u8 = r.get::<_, u8>(2)?;
                    let kind = EdgeKind::from_u8(kind_u8).unwrap_or(EdgeKind::References);
                    let flags = EdgeFlags::from_bits_truncate(r.get::<_, u16>(4)?);
                    Ok(crate::CsrEdgeInput {
                        src: NodeId(r.get::<_, u32>(0)?),
                        dst: NodeId(r.get::<_, u32>(1)?),
                        kind,
                        flags,
                        callsite_line: r.get::<_, u32>(3)?,
                        confidence: flags.provenance().default_confidence_u8(),
                    })
                })?;
                for row in rows {
                    edges.push(row?);
                }
            }
        }

        let mut contracts = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT key, nid FROM contracts WHERE nid IS NOT NULL ORDER BY key ASC")?;
            let rows = stmt.query_map([], |r| {
                Ok(crate::ContractPostingInput {
                    contract_key: r.get::<_, String>(0)?,
                    nid: NodeId(r.get::<_, u32>(1)?),
                })
            })?;
            for row in rows {
                contracts.push(row?);
            }
        }

        Ok(crate::SnapshotBuildInput {
            epoch,
            nonce,
            repo_fingerprint,
            base_commit_oid,
            pkg_count,
            files,
            nodes,
            edges,
            contracts,
            is_portable: true,
        })
    }

    /// Persist (insert or replace) the canonical serialized `FileSurface` blob for `file_id`.
    pub fn upsert_file_surface(&self, file_id: FileId, surface_blob: &[u8]) -> Result<()> {
        let mut stmt = self.conn.prepare_cached(
            "INSERT OR REPLACE INTO file_surfaces (file_id, surface_blob) VALUES (?1, ?2)",
        )?;
        stmt.execute(params![i64::from(file_id.raw()), surface_blob])?;
        Ok(())
    }

    /// Count rows present in `file_surfaces` (returns `0` on legacy `v1` schemas lacking the table).
    pub fn count_file_surfaces(&self) -> Result<usize> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM file_surfaces", [], |r| r.get(0))
            .unwrap_or_default();
        Ok(usize::try_from(count).unwrap_or(0))
    }

    /// Load serialized `FileSurface` blobs for a specific subset of `file_ids`.
    pub fn load_file_surfaces(
        &self,
        file_ids: &[FileId],
    ) -> Result<std::collections::HashMap<FileId, Vec<u8>>> {
        let mut out = std::collections::HashMap::with_capacity(file_ids.len());
        if file_ids.is_empty() {
            return Ok(out);
        }
        let Ok(mut stmt) = self
            .conn
            .prepare_cached("SELECT surface_blob FROM file_surfaces WHERE file_id = ?1")
        else {
            return Ok(out);
        };
        for &fid in file_ids {
            if let Some(blob) = stmt
                .query_row(params![i64::from(fid.raw())], |r| r.get::<_, Vec<u8>>(0))
                .optional()?
            {
                out.insert(fid, blob);
            }
        }
        Ok(out)
    }

    /// Load all persisted `FileSurface` blobs excluding `excluded_fids`.
    pub fn load_all_file_surfaces(
        &self,
        excluded_fids: &std::collections::HashSet<FileId>,
    ) -> Result<std::collections::HashMap<FileId, Vec<u8>>> {
        let mut out = std::collections::HashMap::new();
        let Ok(mut stmt) = self
            .conn
            .prepare("SELECT file_id, surface_blob FROM file_surfaces")
        else {
            return Ok(out);
        };
        let rows = stmt.query_map([], |r| {
            Ok((FileId(r.get::<_, u32>(0)?), r.get::<_, Vec<u8>>(1)?))
        })?;
        for row in rows {
            let (fid, blob) = row?;
            if !excluded_fids.contains(&fid) {
                out.insert(fid, blob);
            }
        }
        Ok(out)
    }

    /// Replace all recorded read-dependency hashes for `file_id`.
    pub fn replace_file_deps(&self, file_id: FileId, dep_hashes: &[i64]) -> Result<()> {
        let fid_i64 = i64::from(file_id.raw());
        let mut del = self
            .conn
            .prepare_cached("DELETE FROM file_deps WHERE file_id = ?1")?;
        del.execute(params![fid_i64])?;
        if dep_hashes.is_empty() {
            return Ok(());
        }
        let mut ins = self.conn.prepare_cached(
            "INSERT OR IGNORE INTO file_deps (dep_hash, file_id) VALUES (?1, ?2)",
        )?;
        for &h in dep_hashes {
            ins.execute(params![h, fid_i64])?;
        }
        Ok(())
    }

    /// Query all distinct `FileId`s that recorded any read-dependency in `dep_hashes`.
    pub fn query_files_by_dep_hashes(&self, dep_hashes: &[i64]) -> Result<Vec<FileId>> {
        if dep_hashes.is_empty() {
            return Ok(Vec::new());
        }
        let Ok(mut stmt) = self
            .conn
            .prepare_cached("SELECT file_id FROM file_deps WHERE dep_hash = ?1")
        else {
            return Ok(Vec::new());
        };
        let mut out = std::collections::BTreeSet::new();
        for &h in dep_hashes {
            let rows = stmt.query_map(params![h], |r| Ok(FileId(r.get::<_, u32>(0)?)))?;
            for row in rows {
                out.insert(row?);
            }
        }
        Ok(out.into_iter().collect())
    }

    /// Upsert pre-computed per-file BM25F field lengths and file kind classification (`W1.1`).
    pub fn upsert_file_bm25_stats(&self, stats: &FileBm25Stats) -> Result<()> {
        let mut stmt = self.conn.prepare_cached(
            "INSERT INTO file_bm25_stats (file_id, len_path, len_symbol, len_sigdoc, len_content, file_kind)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(file_id) DO UPDATE SET
                len_path = excluded.len_path,
                len_symbol = excluded.len_symbol,
                len_sigdoc = excluded.len_sigdoc,
                len_content = excluded.len_content,
                file_kind = excluded.file_kind",
        )?;
        stmt.execute(params![
            i64::from(stats.file_id.raw()),
            i64::from(stats.len_path),
            i64::from(stats.len_symbol),
            i64::from(stats.len_sigdoc),
            i64::from(stats.len_content),
            i64::from(stats.file_kind),
        ])?;
        Ok(())
    }

    /// Load corpus-level single-index BM25F document count and average field lengths (`avl_c`).
    #[must_use]
    pub fn bm25_corpus_averages(&self) -> (usize, [f64; 4]) {
        let Ok(res) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(AVG(len_path), 1.0), COALESCE(AVG(len_symbol), 1.0),
                    COALESCE(AVG(len_sigdoc), 1.0), COALESCE(AVG(len_content), 1.0)
             FROM file_bm25_stats",
            [],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?.max(0) as usize,
                    [
                        r.get::<_, f64>(1)?.max(1.0),
                        r.get::<_, f64>(2)?.max(1.0),
                        r.get::<_, f64>(3)?.max(1.0),
                        r.get::<_, f64>(4)?.max(1.0),
                    ],
                ))
            },
        ) else {
            return (0, [4.0, 20.0, 40.0, 200.0]);
        };
        res
    }

    /// Look up exact per-file BM25F stats for a batch of `FileId`s.
    #[must_use]
    pub fn load_file_bm25_stats(
        &self,
        fids: &[FileId],
    ) -> std::collections::HashMap<FileId, FileBm25Stats> {
        let mut out = std::collections::HashMap::with_capacity(fids.len());
        let Ok(mut stmt) = self.conn.prepare_cached(
            "SELECT len_path, len_symbol, len_sigdoc, len_content, file_kind
             FROM file_bm25_stats WHERE file_id = ?1",
        ) else {
            return out;
        };
        for &fid in fids {
            if let Ok(row) = stmt.query_row(params![i64::from(fid.raw())], |r| {
                Ok(FileBm25Stats {
                    file_id: fid,
                    len_path: r.get::<_, u32>(0)?,
                    len_symbol: r.get::<_, u32>(1)?,
                    len_sigdoc: r.get::<_, u32>(2)?,
                    len_content: r.get::<_, u32>(3)?,
                    file_kind: r.get::<_, u8>(4)?,
                })
            }) {
                out.insert(fid, row);
            }
        }
        out
    }

    /// Exact corpus document frequency `df(term)` via `fts5vocab` in O(|terms| log V).
    #[must_use]
    pub fn query_terms_df(&self, terms: &[String]) -> std::collections::HashMap<String, usize> {
        let mut out = std::collections::HashMap::with_capacity(terms.len());
        let Ok(mut stmt) = self
            .conn
            .prepare_cached("SELECT doc FROM file_content_vocab WHERE term = ?1")
        else {
            return out;
        };
        for t in terms {
            let lower = t.to_ascii_lowercase();
            if lower.is_empty() || out.contains_key(&lower) {
                continue;
            }
            if let Ok(doc) = stmt.query_row(params![lower.as_str()], |r| r.get::<_, i64>(0)) {
                out.insert(lower, doc.max(0) as usize);
            }
        }
        out
    }
}

/// Per-file BM25F field-length & kind row stored in `file_bm25_stats`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileBm25Stats {
    pub file_id: FileId,
    pub len_path: u32,
    pub len_symbol: u32,
    pub len_sigdoc: u32,
    pub len_content: u32,
    /// `0=Code, 1=Test, 2=Other, 3=Config, 4=Doc, 5=Generated`.
    pub file_kind: u8,
}

/// Package row stored in `packages`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PackageRecord {
    pub pkg_id: PackageId,
    pub name: String,
    pub root_path: String,
    pub ecosystem: String,
    pub manifest_rel: String,
    pub flags: u32,
}

/// File row stored in `files`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRecord {
    pub file_id: FileId,
    pub path: String,
    pub pkg_id: PackageId,
    pub content_hash: Vec<u8>,
    pub git_blob_oid: Option<Vec<u8>>,
    pub language: u8,
    pub size: i64,
    pub modified_at: i64,
    pub indexed_at: i64,
    pub node_count: u32,
    pub flags: u32,
    pub errors: Option<String>,
    pub scip_doc_hash: Option<String>,
}

/// Symbol node row stored in `nodes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRow {
    pub nid: NodeId,
    pub semantic_hash: [u8; 16],
    pub file_id: FileId,
    pub pkg_id: PackageId,
    pub kind: NodeKind,
    pub language: u8,
    pub flags: u32,
    pub arity: u8,
    pub start_line: u32,
    pub end_line: u32,
    pub start_col: u16,
    pub end_col: u16,
    pub sig_hash: u64,
    pub name: String,
    pub qualified_name: String,
    pub docstring: Option<String>,
    pub signature: Option<String>,
    pub decorators: Option<String>,
    pub type_params: Option<String>,
    pub return_type: Option<String>,
}

/// Edge metadata payload interned in `edge_meta`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeMetaRecord {
    pub metadata_json: String,
    pub synth_by: Option<String>,
    pub registered_at: Option<FileId>,
}

/// Directed edge row stored in `edges`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeRow {
    pub src: NodeId,
    pub dst: NodeId,
    pub kind: EdgeKind,
    pub callsite_line: u32,
    pub col: u16,
    pub flags: EdgeFlags,
    pub meta_id: Option<i64>,
    /// Confidence score `0..=100` (`0` = default from `flags.provenance()`).
    pub confidence: u8,
}

/// Cross-boundary contract row stored in `contracts`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ContractRecord {
    pub file_id: FileId,
    pub contract_type: ContractKind,
    pub key: String,
    pub role: u8,
    pub seq_order: Option<i64>,
    pub line: u32,
    pub pkg_id: PackageId,
    pub nid: Option<NodeId>,
    pub confidence: u8,
    pub flags: u32,
    pub source_tag: Option<String>,
    pub meta_json: Option<String>,
}

/// Unresolved reference row stored in `unresolved_refs`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UnresolvedRefRecord {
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

/// Passive observed edge row stored in `observed_edges`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedEdgeRecord {
    pub src_nid: NodeId,
    pub dst_nid: NodeId,
    pub source_kind: u8,
    pub test_nid: u32,
    pub hit_count: u32,
    pub confidence: u8,
    pub observed_at: i64,
    pub artifact_hash: [u8; 16],
}

/// Idempotent additive SQLite upgrade from schema v2 (`v0.1.0`) to schema v3 (`v0.2`):
/// adds `edges.confidence`, backfills 2-bit [`pano_core::ProvenanceTier`] flags and confidence
/// from legacy v2 bitflags, ensures `file_bm25_stats` + `file_content_vocab` exist, and rebuilds
/// the FTS5 vocab index.
pub(crate) fn apply_v2_to_v3_upgrade(conn: &Connection) -> Result<()> {
    let has_conf: bool = {
        let mut stmt = conn.prepare("PRAGMA table_info(edges)")?;
        let mut rows = stmt.query([])?;
        let mut found = false;
        while let Some(r) = rows.next()? {
            let name: String = r.get(1)?;
            if name == "confidence" {
                found = true;
                break;
            }
        }
        found
    };
    if !has_conf {
        conn.execute_batch(
            "ALTER TABLE edges ADD COLUMN confidence INTEGER NOT NULL DEFAULT 100;",
        )?;
        // Backfill legacy v2 flags: DYNAMIC (bit 2) -> Ambiguous (20),
        // SYNTHESIZED (bit 1) or CROSS_TIER (bit 4) -> Inferred (80), else Extracted (100).
        conn.execute_batch(
            "UPDATE edges SET
                flags = CASE
                    WHEN (flags & 4) != 0 THEN (flags & 31) | (2 << 5)
                    WHEN (flags & 18) != 0 THEN (flags & 31) | (1 << 5)
                    ELSE flags
                END,
                confidence = CASE
                    WHEN (flags & 4) != 0 THEN 20
                    WHEN (flags & 18) != 0 THEN 80
                    ELSE 100
                END;",
        )?;
    }
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS file_bm25_stats (
             file_id      INTEGER PRIMARY KEY REFERENCES files(file_id) ON DELETE CASCADE,
             len_path     INTEGER NOT NULL DEFAULT 0,
             len_symbol   INTEGER NOT NULL DEFAULT 0,
             len_sigdoc   INTEGER NOT NULL DEFAULT 0,
             len_content  INTEGER NOT NULL DEFAULT 0,
             file_kind    INTEGER NOT NULL DEFAULT 0
         ) WITHOUT ROWID;
         CREATE VIRTUAL TABLE IF NOT EXISTS file_content_vocab USING fts5vocab(file_content_fts, row);",
    )?;
    let _ = conn.execute(
        "INSERT INTO file_content_fts(file_content_fts) VALUES('rebuild')",
        [],
    );
    Ok(())
}

/// Open or initialize `panograph.db` in read-write mode with canonical WAL PRAGMAs and DDL.
pub fn open_db_rw(path: &Path) -> Result<PanoDb> {
    let already_initialized = path.exists() && fs::metadata(path).map(|m| m.len() > 0).unwrap_or(false);
    if !already_initialized
        && let Some(parent) = path.parent()
    {
        fs::create_dir_all(parent)?;
    }
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;

    // Fast path for already-initialized Schema v1 DBs: skip redundant 250-line DDL parse and
    // WAL mode re-negotiation (cuts `sync_project` open latency from ~4ms to ~0.15ms!).
    if already_initialized {
        conn.execute_batch(
            "PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -32000;",
        )?;
        let ver: Option<i64> = conn
            .query_row("SELECT MAX(version) FROM schema_versions", [], |r| r.get(0))
            .optional()
            .ok()
            .flatten()
            .flatten();
        if ver == Some(i64::from(DB_SCHEMA_VERSION)) {
            return Ok(PanoDb {
                conn,
                mode: DbOpenMode::ReadWrite,
                source_path: path.to_path_buf(),
            });
        }
    }

    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         PRAGMA temp_store = MEMORY;
         PRAGMA cache_size = -32000;",
    )?;

    conn.execute_batch(SCHEMA_V1_DDL)?;

    let existing_ver: Option<i64> = conn
        .query_row("SELECT MAX(version) FROM schema_versions", [], |r| r.get(0))
        .optional()?
        .flatten();

    if existing_ver.is_none() {
        let now = unix_timestamp_secs();
        conn.execute(
            "INSERT INTO schema_versions (version, applied_at, description) VALUES (?1, ?2, ?3)",
            params![
                i64::from(DB_SCHEMA_VERSION),
                now,
                "Panograph D1 canonical schema v3"
            ],
        )?;
    } else if let Some(ver) = existing_ver
        && ver < i64::from(DB_SCHEMA_VERSION)
    {
        // Additive v2 -> v3 upgrade so opening an existing v0.1.0 `panograph.db` in RW mode
        // never fails when inserting `edges.confidence` or querying `file_content_vocab`.
        apply_v2_to_v3_upgrade(&conn)?;
        let now = unix_timestamp_secs();
        conn.execute(
            "INSERT OR REPLACE INTO schema_versions (version, applied_at, description) VALUES (?1, ?2, ?3)",
            params![
                i64::from(DB_SCHEMA_VERSION),
                now,
                "Panograph D1 additive upgrade v3: edge confidence, BM25F stats, fts5vocab"
            ],
        )?;
    }

    // Ensure root package (pkg_id = 0) exists by default so files can reference it cleanly.
    conn.execute(
        "INSERT OR IGNORE INTO packages (pkg_id, name, root_path, ecosystem, manifest_rel, flags)
         VALUES (0, 'root', '', 'generic', '', 0)",
        [],
    )?;

    let db = PanoDb {
        conn,
        mode: DbOpenMode::ReadWrite,
        source_path: path.to_path_buf(),
    };

    if db.get_metadata("version_envelope")?.is_none() {
        db.set_version_envelope(&VersionEnvelope::current())?;
    }

    Ok(db)
}

/// Open any SQLite database (`panograph.db` or legacy `codegraph.db`) strictly read-only,
/// implementing the exact §3.6 `0444`/`0555` fallback protocol:
///
/// 1. Probe parent directory writability (`O_CREAT | O_EXCL` probe file + immediate `unlink`).
/// 2. If the directory is writable (and DB file is readable), open directly with
///    `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`.
/// 3. If the directory is non-writable (`0555`/`EROFS`/`EACCES`) or the DB file itself is
///    read-only alongside a non-writable directory:
///    - Check `<db>-wal`:
///      - **Absent or `0` bytes:** open with `file:<escaped>?immutable=1` +
///        `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`. Zero writes, zero cache copy.
///      - **Non-empty (`> 0` bytes):** NEVER pass `immutable=1` (which ignores `-wal`).
///        Copy `(db, -wal, -shm)` into an isolated cache directory
///        (`$XDG_CACHE_HOME/panograph/ro-cache/<hash>/` or `opts.ro_cache_dir`),
///        run `PRAGMA wal_checkpoint(TRUNCATE)` on the copy, then open the checkpointed copy
///        strictly RO (`immutable=1` + `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`).
///        Zero bytes are ever modified in the source directory.
pub fn open_db_ro(path: &Path, opts: &RoOpenOptions) -> Result<PanoDb> {
    let (conn, mode) = open_raw_sqlite_ro(path, opts)?;
    Ok(PanoDb {
        conn,
        mode,
        source_path: path.to_path_buf(),
    })
}

/// Strict zero-touch read-only opener for legacy `.codegraph/codegraph.db`:
/// guarantees zero files created or modified inside `.codegraph/` even when the directory is writable.
pub(crate) fn open_legacy_sqlite_ro(
    path: &Path,
    opts: &RoOpenOptions,
) -> Result<(Connection, DbOpenMode)> {
    if !path.exists() {
        return Err(StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("sqlite database not found: {}", path.display()),
        )));
    }

    let wal_path = sibling_with_suffix(path, "-wal");
    let wal_size = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);

    if wal_size == 0 {
        let uri = sqlite_file_uri(path, true);
        let conn = Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch("PRAGMA query_only = ON;")?;
        conn.execute_batch(PAGE_CACHE)?;
        return Ok((conn, DbOpenMode::ReadOnlyImmutable));
    }

    stage_and_checkpoint_ro(path, &wal_path, opts)
}

/// Upper limit of the page cache, as for the write connection. With the SQLite default of 2 MB one
/// query reads the same pages again and again. Pages are allocated only when a query reads them.
const PAGE_CACHE: &str = "PRAGMA cache_size = -32000;";

/// Low-level strict read-only opener implementing §3.6 `0444`/`0555` fallback protocol.
pub(crate) fn open_raw_sqlite_ro(
    path: &Path,
    opts: &RoOpenOptions,
) -> Result<(Connection, DbOpenMode)> {
    if !path.exists() {
        return Err(StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("sqlite database not found: {}", path.display()),
        )));
    }

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let dir_writable = probe_dir_writable(parent);
    let wal_path = sibling_with_suffix(path, "-wal");
    let wal_size = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);

    if dir_writable {
        // Directory is writable, so SQLite can create/mmap -shm if needed while still
        // enforcing strict read-only access on the DB content.
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;")?;
        conn.execute_batch(PAGE_CACHE)?;
        return Ok((conn, DbOpenMode::ReadOnlyDirect));
    }

    // Directory is NOT writable (e.g. 0555 / RO mount / 0444 read-only fixture).
    if wal_size == 0 {
        // Case A: -wal absent or 0 bytes -> safe to use immutable=1 directly.
        let uri = sqlite_file_uri(path, true);
        let conn = Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch("PRAGMA query_only = ON;")?;
        conn.execute_batch(PAGE_CACHE)?;
        return Ok((conn, DbOpenMode::ReadOnlyImmutable));
    }

    // Case B: Non-writable dir AND non-empty -wal (> 0 bytes).
    stage_and_checkpoint_ro(path, &wal_path, opts)
}

fn stage_and_checkpoint_ro(
    path: &Path,
    wal_path: &Path,
    opts: &RoOpenOptions,
) -> Result<(Connection, DbOpenMode)> {
    // Stage (db, -wal, -shm) into an isolated cache directory, checkpoint the copy,
    // and open the checkpointed copy strictly read-only.
    let cache_root = resolve_ro_cache_dir(path, opts)?;
    fs::create_dir_all(&cache_root)?;

    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let stage_dir = cache_root.join(format!(".tmp.{pid}.{nanos}"));
    fs::create_dir_all(&stage_dir)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("panograph.db");
    let staged_db = stage_dir.join(file_name);
    let staged_wal = sibling_with_suffix(&staged_db, "-wal");
    let staged_shm = sibling_with_suffix(&staged_db, "-shm");

    // Copy source DB, -wal, and optional -shm strictly read-only from source.
    fs::copy(path, &staged_db)?;
    make_file_writable(&staged_db)?;

    fs::copy(wal_path, &staged_wal)?;
    make_file_writable(&staged_wal)?;

    let shm_path = sibling_with_suffix(path, "-shm");
    if shm_path.exists() {
        fs::copy(&shm_path, &staged_shm)?;
        make_file_writable(&staged_shm)?;
    }

    // Checkpoint the staged copy so every WAL frame is folded into the main DB file.
    {
        let rw_copy = Connection::open_with_flags(
            &staged_db,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        rw_copy.execute_batch(
            "PRAGMA busy_timeout = 5000;
             PRAGMA wal_checkpoint(TRUNCATE);
             PRAGMA journal_mode = DELETE;",
        )?;
    }

    // Clean up any leftover -wal / -shm in the staged copy and atomically publish into cache_root.
    let _ = fs::remove_file(&staged_wal);
    let _ = fs::remove_file(&staged_shm);

    let final_cache_db = cache_root.join(format!("{file_name}.checkpointed.{pid}.{nanos}"));
    fs::rename(&staged_db, &final_cache_db)?;
    let _ = fs::remove_dir_all(&stage_dir);

    let uri = sqlite_file_uri(&final_cache_db, true);
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.execute_batch("PRAGMA query_only = ON;")?;
    conn.execute_batch(PAGE_CACHE)?;

    Ok((
        conn,
        DbOpenMode::ReadOnlyCheckpointedCache {
            cache_path: final_cache_db,
        },
    ))
}

/// Probe directory writability via `O_CREAT | O_EXCL` temp file + immediate `unlink`.
pub(crate) fn probe_dir_writable(dir: &Path) -> bool {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let probe = dir.join(format!(".pano.probe.{pid}.{nanos}"));
    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn sibling_with_suffix(base: &Path, suffix: &str) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn sqlite_file_uri(path: &Path, immutable: bool) -> String {
    let abs = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let raw = abs.to_string_lossy();
    let mut escaped = String::with_capacity(raw.len() + 32);
    escaped.push_str("file:");
    for b in raw.bytes() {
        match b {
            b'%' => escaped.push_str("%25"),
            b'?' => escaped.push_str("%3F"),
            b'#' => escaped.push_str("%23"),
            b' ' => escaped.push_str("%20"),
            _ => escaped.push(b as char),
        }
    }
    if immutable {
        escaped.push_str("?immutable=1");
    }
    escaped
}

fn resolve_ro_cache_dir(db_path: &Path, opts: &RoOpenOptions) -> Result<PathBuf> {
    let canonical = db_path
        .canonicalize()
        .unwrap_or_else(|_| db_path.to_path_buf());
    let hash = blake3::hash(canonical.to_string_lossy().as_bytes()).to_hex();
    let base = if let Some(explicit) = &opts.ro_cache_dir {
        explicit.clone()
    } else if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        PathBuf::from(xdg).join("panograph").join("ro-cache")
    } else if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        PathBuf::from(home)
            .join(".cache")
            .join("panograph")
            .join("ro-cache")
    } else {
        std::env::temp_dir().join("panograph").join("ro-cache")
    };
    Ok(base.join(&hash[..24]))
}

#[cfg(unix)]
fn make_file_writable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(perms.mode() | 0o600);
    fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(not(unix))]
fn make_file_writable(path: &Path) -> Result<()> {
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_readonly(false);
    fs::set_permissions(path, perms)?;
    Ok(())
}

pub(crate) fn unix_timestamp_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
