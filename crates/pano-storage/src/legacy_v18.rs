//! Strict read-only compatibility adapter for legacy `.codegraph/codegraph.db` (`v18`).
//!
//! Guarantees:
//! - Always opens strictly read-only (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`)
//!   using the exact `0444`/`0555` fallback protocol from [`crate::db`].
//! - Never runs migrations, never writes WAL frames, and never creates files in `.codegraph/`.
//! - Maps legacy TEXT-keyed `nodes`, `edges`, and `files` into `pano-core` domain structs
//!   for read-only queries and non-destructive `pano migrate`.
//! - Serves lazy, index-backed point lookups (`rowid`, `lower(name)`, `file_path`,
//!   `nodes_fts`, `name_segment_vocab`, `edges(source|target, kind)`) so large
//!   databases open without materializing every node and edge.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use pano_core::{EdgeFlags, EdgeKind, NodeKind};
use rusqlite::{Connection, OpenFlags, OptionalExtension};

use crate::db::{DbOpenMode, RoOpenOptions, open_legacy_sqlite_ro};
use crate::{Result, StorageError};

/// Databases at or below this node count answer segment/substring lookups with an
/// exact `LIKE` scan (a few ms); larger ones use `name_segment_vocab` + `nodes_fts`.
pub const LEGACY_EXACT_SCAN_MAX_NODES: u64 = 30_000;

/// Max `IN (...)` parameters per batched rowid query.
const ROWID_BATCH: usize = 400;

/// Container kinds used for enclosing-type (owner) resolution.
const CONTAINER_KINDS_SQL: &str =
    "'class','struct','interface','trait','protocol','enum','Class','Struct','Interface','Trait','Protocol','Enum'";

/// Highest legacy `codegraph` SQLite schema version supported by the RO adapter.
pub const MAX_LEGACY_V18_SCHEMA_VER: u32 = 18;

/// Summary metadata extracted from a legacy `v18` `.codegraph/codegraph.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyIndexSummary {
    pub schema_version: u32,
    pub file_count: u64,
    pub node_count: u64,
    pub edge_count: u64,
    pub has_nodes_fts: bool,
    pub has_object_members_fts: bool,
    pub has_file_content_fts: bool,
    pub open_mode: DbOpenMode,
}

/// Legacy file row read from `.codegraph/codegraph.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyFileRecord {
    pub path: String,
    pub content_hash: String,
    pub language: String,
    pub size: i64,
    pub modified_at: i64,
    pub indexed_at: i64,
}

/// Legacy symbol node row mapped into `pano-core` domain types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyNodeRecord {
    pub legacy_id: String,
    pub rowid: u32,
    pub kind: NodeKind,
    pub name: String,
    pub qualified_name: String,
    pub file_path: String,
    pub language: String,
    pub start_line: u32,
    pub end_line: u32,
    pub start_col: u16,
    pub end_col: u16,
    pub docstring: Option<String>,
    pub signature: Option<String>,
    pub is_exported: bool,
    pub is_async: bool,
    pub is_static: bool,
}

/// Legacy directed edge row mapped into `pano-core` domain types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyEdgeRecord {
    pub source_legacy_id: String,
    pub target_legacy_id: String,
    pub kind: EdgeKind,
    pub line: u32,
    pub flags: EdgeFlags,
    pub metadata_json: Option<String>,
}

/// One edge incident to a looked-up node, with the peer already mapped to its `rowid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyAdjacentRow {
    pub peer_rowid: u32,
    pub kind: EdgeKind,
    pub line: u32,
    pub flags: EdgeFlags,
    pub metadata_json: Option<String>,
}

/// Strict read-only reader over a legacy `.codegraph/codegraph.db` (`<= v18`).
pub struct LegacyV18Store {
    conn: Connection,
    open_mode: DbOpenMode,
    source_path: PathBuf,
    schema_version: u32,
    /// `SELECT` list producing a [`LegacyNodeRecord`] via [`map_node_row`] (alias `n`).
    node_cols: String,
    edge_line_col: &'static str,
    edge_meta_col: &'static str,
    has_edges: bool,
    has_nodes_fts: bool,
    has_segment_vocab: bool,
    has_file_content_fts: bool,
    has_is_exported: bool,
    node_count: u64,
}

/// Inspect a SQLite database strictly read-only to determine whether it is a legacy `v18`
/// `.codegraph/codegraph.db` (TEXT `nodes.id` column and `schema_versions <= 18`).
pub fn is_legacy_v18_db(path: &Path, opts: &RoOpenOptions) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    let (conn, _mode) = open_legacy_conn(path, opts)?;
    detect_legacy_schema(&conn).map(|ver| ver.is_some())
}

/// Open the legacy connection strictly read-only.
///
/// When a live writer (e.g. a `codegraph` daemon) owns a non-empty `-wal` **and** its
/// `-shm` exists, read through the WAL with a plain `SQLITE_OPEN_READ_ONLY` connection
/// (`mode=ro`): SQLite creates no file, never writes the database or `-wal`, and no
/// staging copy of the database is made. Any failure falls back to the `0444`/`0555`
/// protocol in [`open_legacy_sqlite_ro`] (`immutable=1` or a checkpointed staging copy).
fn open_legacy_conn(path: &Path, opts: &RoOpenOptions) -> Result<(Connection, DbOpenMode)> {
    let wal = sibling_with_suffix(path, "-wal");
    let shm = sibling_with_suffix(path, "-shm");
    let wal_size = fs::metadata(&wal).map(|m| m.len()).unwrap_or(0);
    if wal_size > 0 && shm.exists() {
        if let Ok(conn) = open_live_wal_ro(path) {
            return Ok((conn, DbOpenMode::ReadOnlyDirect));
        }
    }
    open_legacy_sqlite_ro(path, opts)
}

fn open_live_wal_ro(path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;")?;
    // Force a WAL-index read now so an unusable `-shm` fails here, not mid-query.
    conn.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))?;
    Ok(conn)
}

fn sibling_with_suffix(base: &Path, suffix: &str) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

impl LegacyV18Store {
    /// Open a legacy `.codegraph/codegraph.db` strictly read-only.
    ///
    /// Rejects non-legacy databases (e.g. D1 `panograph.db` where `nodes` uses integer `nid`).
    pub fn open(path: &Path, opts: &RoOpenOptions) -> Result<Self> {
        Self::open_if_legacy(path, opts)?.ok_or_else(|| {
            StorageError::Legacy(format!(
                "{} is not a legacy <= v18 codegraph database",
                path.display()
            ))
        })
    }

    /// Open `path` strictly read-only; `Ok(None)` when it is missing or not a legacy
    /// `<= v18` database. Opens one connection only (no separate detection pass).
    pub fn open_if_legacy(path: &Path, opts: &RoOpenOptions) -> Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        let (conn, open_mode) = open_legacy_conn(path, opts)?;
        let Some(schema_version) = detect_legacy_schema(&conn)? else {
            return Ok(None);
        };
        let node_col_names = table_columns(&conn, "nodes")?;
        let has_is_exported = node_col_names.iter().any(|c| c == "is_exported");
        let node_cols = build_node_cols(&node_col_names);
        let has_edges = table_exists(&conn, "edges")?;
        let (edge_line_col, edge_meta_col) = if has_edges {
            let cols = table_columns(&conn, "edges")?;
            (
                if cols.iter().any(|c| c == "line") {
                    "CAST(COALESCE(e.line, 0) AS INTEGER)"
                } else {
                    "0"
                },
                if cols.iter().any(|c| c == "metadata") {
                    "e.metadata"
                } else {
                    "NULL"
                },
            )
        } else {
            ("0", "NULL")
        };
        let node_count: i64 = conn.query_row("SELECT COUNT(*) FROM nodes", [], |r| r.get(0))?;
        Ok(Some(Self {
            has_nodes_fts: table_exists(&conn, "nodes_fts")?,
            has_segment_vocab: table_exists(&conn, "name_segment_vocab")?,
            has_file_content_fts: table_exists(&conn, "file_content_fts")?,
            has_is_exported,
            conn,
            open_mode,
            source_path: path.to_path_buf(),
            schema_version,
            node_cols,
            edge_line_col,
            edge_meta_col,
            has_edges,
            node_count: u64::try_from(node_count).unwrap_or(0),
        }))
    }

    /// Underlying read-only open mode chosen by the `0444`/`0555` fallback protocol.
    #[must_use]
    pub fn open_mode(&self) -> &DbOpenMode {
        &self.open_mode
    }

    /// Original source path of the legacy database.
    #[must_use]
    pub fn source_path(&self) -> &Path {
        &self.source_path
    }

    /// Detected legacy schema version (`<= 18`).
    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Collect summary counts and FTS feature availability from the legacy store.
    pub fn summary(&self) -> Result<LegacyIndexSummary> {
        let file_count: i64 = if table_exists(&self.conn, "files")? {
            self.conn
                .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))?
        } else {
            0
        };
        let node_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM nodes", [], |r| r.get(0))?;
        let edge_count: i64 = if table_exists(&self.conn, "edges")? {
            self.conn
                .query_row("SELECT COUNT(*) FROM edges", [], |r| r.get(0))?
        } else {
            0
        };

        Ok(LegacyIndexSummary {
            schema_version: self.schema_version,
            file_count: u64::try_from(file_count).unwrap_or(0),
            node_count: u64::try_from(node_count).unwrap_or(0),
            edge_count: u64::try_from(edge_count).unwrap_or(0),
            has_nodes_fts: table_exists(&self.conn, "nodes_fts")?,
            has_object_members_fts: table_exists(&self.conn, "object_members_fts")?,
            has_file_content_fts: table_exists(&self.conn, "file_content_fts")?,
            open_mode: self.open_mode.clone(),
        })
    }

    /// Read all tracked files from the legacy database.
    pub fn read_files(&self) -> Result<Vec<LegacyFileRecord>> {
        if !table_exists(&self.conn, "files")? {
            return Ok(Vec::new());
        }
        let cols = table_columns(&self.conn, "files")?;
        let hash_col = if cols.iter().any(|c| c == "content_hash") {
            "COALESCE(content_hash, '')"
        } else {
            "''"
        };
        let lang_col = if cols.iter().any(|c| c == "language") {
            "COALESCE(language, 'unknown')"
        } else {
            "'unknown'"
        };
        let size_col = if cols.iter().any(|c| c == "size") {
            "CAST(COALESCE(size, 0) AS INTEGER)"
        } else {
            "0"
        };
        let mod_col = if cols.iter().any(|c| c == "modified_at") {
            "CAST(COALESCE(modified_at, 0) AS INTEGER)"
        } else {
            "0"
        };
        let idx_col = if cols.iter().any(|c| c == "indexed_at") {
            "CAST(COALESCE(indexed_at, 0) AS INTEGER)"
        } else {
            "0"
        };

        let sql = format!(
            "SELECT path, {hash_col}, {lang_col}, {size_col}, {mod_col}, {idx_col} FROM files ORDER BY path ASC"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], |r| {
            Ok(LegacyFileRecord {
                path: r.get(0)?,
                content_hash: r.get(1)?,
                language: r.get(2)?,
                size: r.get(3)?,
                modified_at: r.get(4)?,
                indexed_at: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Read all symbol nodes from the legacy database, mapped to `pano-core` [`NodeKind`].
    pub fn read_nodes(&self) -> Result<Vec<LegacyNodeRecord>> {
        self.query_nodes("ORDER BY n.rowid ASC", [])
    }

    /// Total node count, computed once at open.
    #[must_use]
    pub const fn node_count(&self) -> u64 {
        self.node_count
    }

    /// Whether the database is small enough for exact `LIKE` scans
    /// ([`LEGACY_EXACT_SCAN_MAX_NODES`]).
    #[must_use]
    pub const fn prefers_exact_scan(&self) -> bool {
        self.node_count <= LEGACY_EXACT_SCAN_MAX_NODES
    }

    /// Whether the legacy `file_content_fts(file_path, imports, split_names, body_tokens)` exists.
    #[must_use]
    pub const fn has_file_content_fts(&self) -> bool {
        self.has_file_content_fts
    }

    fn query_nodes<P: rusqlite::Params>(&self, tail: &str, params: P) -> Result<Vec<LegacyNodeRecord>> {
        let sql = format!("SELECT {} FROM nodes n {tail}", self.node_cols);
        let mut stmt = self.conn.prepare_cached(&sql)?;
        let rows = stmt.query_map(params, map_node_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn query_rowids<P: rusqlite::Params>(&self, sql: &str, params: P) -> Result<Vec<u32>> {
        let mut stmt = self.conn.prepare_cached(sql)?;
        let rows = stmt.query_map(params, |r| r.get::<_, i64>(0))?;
        let mut out = Vec::new();
        for row in rows {
            if let Ok(v) = u32::try_from(row?) {
                out.push(v);
            }
        }
        Ok(out)
    }

    /// Every node `rowid` in ascending order (no row bodies).
    pub fn all_node_rowids(&self) -> Result<Vec<u32>> {
        self.query_rowids("SELECT rowid FROM nodes ORDER BY rowid ASC", [])
    }

    /// `(rowid, kind)` for every node in ascending `rowid` order.
    pub fn all_node_kinds(&self) -> Result<Vec<(u32, NodeKind)>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT rowid, kind FROM nodes ORDER BY rowid ASC")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (rowid, kind) = row?;
            if let Ok(rowid) = u32::try_from(rowid) {
                out.push((rowid, parse_node_kind(&kind)));
            }
        }
        Ok(out)
    }

    /// Point lookup of one node by `rowid`.
    pub fn node_by_rowid(&self, rowid: u32) -> Result<Option<LegacyNodeRecord>> {
        Ok(self
            .query_nodes("WHERE n.rowid = ?1", [i64::from(rowid)])?
            .into_iter()
            .next())
    }

    /// Batched point lookups by `rowid` (missing rowids are skipped), ascending `rowid`.
    pub fn nodes_by_rowids(&self, rowids: &[u32]) -> Result<Vec<LegacyNodeRecord>> {
        let mut out = Vec::with_capacity(rowids.len());
        for chunk in rowids.chunks(ROWID_BATCH) {
            let placeholders = vec!["?"; chunk.len()].join(",");
            let params: Vec<i64> = chunk.iter().map(|&r| i64::from(r)).collect();
            out.extend(self.query_nodes(
                &format!("WHERE n.rowid IN ({placeholders}) ORDER BY n.rowid"),
                rusqlite::params_from_iter(params),
            )?);
        }
        Ok(out)
    }

    /// Nodes whose `lower(name)` equals `lower` (uses `idx_nodes_lower_name`).
    pub fn nodes_by_lower_name(&self, lower: &str) -> Result<Vec<LegacyNodeRecord>> {
        self.query_nodes("WHERE lower(n.name) = ?1 ORDER BY n.rowid", [lower])
    }

    /// Nodes whose `lower(qualified_name)` equals `lower`, found through the leaf name
    /// after the last `/`, `::`, `.`, `#` or `\` separator (index-backed, no scan).
    pub fn nodes_by_lower_qualified(&self, lower: &str) -> Result<Vec<LegacyNodeRecord>> {
        let mut tails: Vec<&str> = Vec::new();
        for sep in ["/", "::", ".", "#", "\\"] {
            if let Some((_, tail)) = lower.rsplit_once(sep) {
                if !tail.is_empty() && !tails.contains(&tail) {
                    tails.push(tail);
                }
            }
        }
        let mut out: BTreeMap<u32, LegacyNodeRecord> = BTreeMap::new();
        for tail in tails {
            for rec in self.nodes_by_lower_name(tail)? {
                if rec.qualified_name.to_ascii_lowercase() == lower {
                    out.insert(rec.rowid, rec);
                }
            }
        }
        Ok(out.into_values().collect())
    }

    /// Candidate nodes whose `qualified_name` may contain identifier segment `seg`
    /// (lowercase ASCII alphanumeric). The caller verifies the exact segment split.
    ///
    /// Small databases use one unbounded `LIKE` scan; large ones use
    /// [`Self::segment_candidates_indexed`] (at most `limit` rows). Lowest `rowid` first.
    pub fn segment_candidates(&self, seg: &str, limit: usize) -> Result<Vec<LegacyNodeRecord>> {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Ok(Vec::new());
        }
        if self.prefers_exact_scan() || (!self.has_segment_vocab && !self.has_nodes_fts) {
            // Small database: return every superset row so the caller's exact segment
            // filter loses nothing (`limit` applies to the indexed path only).
            return self.query_nodes(
                "WHERE n.qualified_name LIKE ?1 ORDER BY n.rowid",
                [format!("%{seg}%")],
            );
        }
        self.segment_candidates_indexed(seg, limit)
    }

    /// Index-only segment candidates: `name_segment_vocab` names (plus `Owner::m` /
    /// `Owner.m` members of those names) and `nodes_fts` prefix matches on
    /// `name`/`qualified_name`. At most `limit` rows, lowest `rowid` first.
    pub fn segment_candidates_indexed(&self, seg: &str, limit: usize) -> Result<Vec<LegacyNodeRecord>> {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Ok(Vec::new());
        }
        let lim = limit_i64(limit);
        let mut rowids: Vec<u32> = Vec::new();
        if self.has_segment_vocab {
            rowids.extend(self.query_rowids(
                "SELECT n.rowid FROM nodes n
                 WHERE n.name IN (SELECT name FROM name_segment_vocab WHERE segment = ?1)
                 ORDER BY n.rowid LIMIT ?2",
                rusqlite::params![seg, lim],
            )?);
            // Expand `Owner::m` / `Owner.m` only for selective segments (<= 200 distinct
            // owner names) so high-frequency 2-letter segments (`is`, `in`, `id`) do not
            // fan out into thousands of range probes; `nodes_fts` below also covers them.
            if rowids.len() < limit {
                let owners: Vec<String> = {
                    let mut stmt = self.conn.prepare_cached(
                        "SELECT name FROM name_segment_vocab WHERE segment = ?1 LIMIT 201",
                    )?;
                    let rows = stmt.query_map([seg], |r| r.get::<_, String>(0))?;
                    rows.collect::<std::result::Result<_, _>>()?
                };
                if owners.len() <= 200 {
                    let mut stmt = self.conn.prepare_cached(
                        "SELECT rowid FROM nodes WHERE qualified_name >= ?1 AND qualified_name < ?2 LIMIT ?3",
                    )?;
                    let cap = limit.saturating_mul(4).max(4000);
                    'owners: for owner in &owners {
                        for (lo, hi) in [("::", ":;"), (".", "/")] {
                            let rows = stmt.query_map(
                                rusqlite::params![format!("{owner}{lo}"), format!("{owner}{hi}"), lim],
                                |r| r.get::<_, i64>(0),
                            )?;
                            for row in rows {
                                if let Ok(v) = u32::try_from(row?) {
                                    rowids.push(v);
                                }
                            }
                            if rowids.len() > cap {
                                break 'owners;
                            }
                        }
                    }
                }
            }
        }
        if self.has_nodes_fts {
            rowids.extend(self.fts_rowids(&format!("{{name qualified_name}}: \"{seg}\"*"), limit)?);
        }
        rowids.sort_unstable();
        rowids.dedup();
        rowids.truncate(limit);
        self.nodes_by_rowids(&rowids)
    }

    /// `nodes_fts MATCH` rowids ordered by `bm25(nodes_fts)` (empty when `nodes_fts` is
    /// absent or the expression is rejected).
    pub fn fts_rowids(&self, match_expr: &str, limit: usize) -> Result<Vec<u32>> {
        if !self.has_nodes_fts || match_expr.trim().is_empty() {
            return Ok(Vec::new());
        }
        Ok(self
            .query_rowids(
                "SELECT rowid FROM nodes_fts WHERE nodes_fts MATCH ?1 ORDER BY bm25(nodes_fts) LIMIT ?2",
                rusqlite::params![match_expr, limit_i64(limit)],
            )
            .unwrap_or_default())
    }

    /// `nodes_fts MATCH` rowids pushed down with a `file_path LIKE ?` prefix filter and
    /// ordered by `bm25(nodes_fts)` — avoids scanning outside a monorepo sub-project.
    pub fn fts_rowids_with_path_prefix(
        &self,
        match_expr: &str,
        path_prefix: &str,
        limit: usize,
    ) -> Result<Vec<u32>> {
        if !self.has_nodes_fts || match_expr.trim().is_empty() {
            return Ok(Vec::new());
        }
        let like_pat = format!("{path_prefix}%");
        Ok(self
            .query_rowids(
                "SELECT n.rowid
                 FROM nodes_fts
                 JOIN nodes n ON n.rowid = nodes_fts.rowid
                 WHERE nodes_fts MATCH ?1 AND n.file_path LIKE ?2
                 ORDER BY bm25(nodes_fts)
                 LIMIT ?3",
                rusqlite::params![match_expr, like_pat, limit_i64(limit)],
            )
            .unwrap_or_default())
    }

    /// Nodes whose `name` contains one of `name_needles` or whose `qualified_name` contains
    /// one of `qualified_needles`, with the same semantics as
    /// `to_ascii_lowercase().contains(lowercase_needle)` (`LIKE` is ASCII case-insensitive).
    /// Lowest `rowid` first, skipping `exclude`.
    pub fn nodes_containing(
        &self,
        name_needles: &[&str],
        qualified_needles: &[&str],
        exclude: &[u32],
        limit: usize,
    ) -> Result<Vec<LegacyNodeRecord>> {
        let mut clauses = Vec::new();
        let mut params: Vec<String> = Vec::new();
        for (col, needles) in [("name", name_needles), ("qualified_name", qualified_needles)] {
            for n in needles.iter().filter(|n| !n.is_empty()) {
                let pat = like_contains(n);
                let i = match params.iter().position(|p| *p == pat) {
                    Some(pos) => pos + 1,
                    None => {
                        params.push(pat);
                        params.len()
                    }
                };
                let clause = format!("n.{col} LIKE ?{i} ESCAPE '\\'");
                if !clauses.contains(&clause) {
                    clauses.push(clause);
                }
            }
        }
        if clauses.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let excl = if exclude.is_empty() {
            String::new()
        } else {
            let ids: Vec<String> = exclude.iter().map(u32::to_string).collect();
            format!("AND n.rowid NOT IN ({})", ids.join(","))
        };
        let tail = format!(
            "WHERE ({}) {excl} ORDER BY n.rowid LIMIT {}",
            clauses.join(" OR "),
            limit_i64(limit)
        );
        self.query_nodes(&tail, rusqlite::params_from_iter(params))
    }

    /// Nodes of one file ordered by `(start_line, rowid)` (uses `idx_nodes_file_line`).
    pub fn nodes_in_file(&self, file_path: &str, limit: Option<usize>) -> Result<Vec<LegacyNodeRecord>> {
        let lim = limit.map_or(-1, limit_i64);
        self.query_nodes(
            "WHERE n.file_path = ?1
             ORDER BY CAST(COALESCE(n.start_line, 0) AS INTEGER), n.rowid LIMIT ?2",
            rusqlite::params![file_path, lim],
        )
    }

    /// Container nodes (class/struct/interface/trait/protocol/enum) of one file.
    pub fn containers_in_file(&self, file_path: &str) -> Result<Vec<LegacyNodeRecord>> {
        self.query_nodes(
            &format!("WHERE n.file_path = ?1 AND n.kind IN ({CONTAINER_KINDS_SQL}) ORDER BY n.rowid"),
            [file_path],
        )
    }

    /// Smallest non-file node spanning `line` in `file_path` (ties: lowest `rowid`).
    pub fn enclosing_node(&self, file_path: &str, line: u32) -> Result<Option<LegacyNodeRecord>> {
        Ok(self
            .query_nodes(
                "WHERE n.file_path = ?1
                   AND CAST(COALESCE(n.start_line, 0) AS INTEGER) <= ?2
                   AND CAST(COALESCE(n.end_line, 0) AS INTEGER) >= ?2
                   AND lower(n.kind) <> 'file'
                 ORDER BY CAST(COALESCE(n.end_line, 0) AS INTEGER)
                            - CAST(COALESCE(n.start_line, 0) AS INTEGER),
                          n.rowid
                 LIMIT 1",
                rusqlite::params![file_path, i64::from(line)],
            )?
            .into_iter()
            .next())
    }

    /// Node rowids whose `kind` column equals one of `kinds` (exact strings, index-backed),
    /// ascending.
    pub fn rowids_by_kind(&self, kinds: &[&str]) -> Result<Vec<u32>> {
        if kinds.is_empty() {
            return Ok(Vec::new());
        }
        let placeholders = vec!["?"; kinds.len()].join(",");
        let mut out = self.query_rowids(
            &format!("SELECT rowid FROM nodes WHERE kind IN ({placeholders})"),
            rusqlite::params_from_iter(kinds.iter()),
        )?;
        out.sort_unstable();
        Ok(out)
    }

    /// `(file_path, node count)` for every distinct `nodes.file_path` (covering index scan).
    pub fn file_node_counts(&self) -> Result<Vec<(String, u64)>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT file_path, COUNT(*) FROM nodes GROUP BY file_path")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (p, c) = row?;
            out.push((p, u64::try_from(c).unwrap_or(0)));
        }
        Ok(out)
    }

    /// Language of the lowest-`rowid` node in `file_path`.
    pub fn first_language_for_path(&self, file_path: &str) -> Result<Option<String>> {
        Ok(self
            .query_nodes("WHERE n.file_path = ?1 ORDER BY n.rowid LIMIT 1", [file_path])?
            .into_iter()
            .next()
            .map(|r| r.language))
    }

    /// Edges leaving node `rowid`, in global `ORDER BY source, target, kind` order.
    pub fn edges_from(&self, rowid: u32) -> Result<Vec<LegacyAdjacentRow>> {
        self.incident_edges(rowid, "source", "target")
    }

    /// Edges entering node `rowid`, in global `ORDER BY source, target, kind` order.
    pub fn edges_to(&self, rowid: u32) -> Result<Vec<LegacyAdjacentRow>> {
        self.incident_edges(rowid, "target", "source")
    }

    fn incident_edges(&self, rowid: u32, this_col: &str, peer_col: &str) -> Result<Vec<LegacyAdjacentRow>> {
        if !self.has_edges {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT p.rowid, e.kind, {line}, {meta}
             FROM edges e JOIN nodes p ON p.id = e.{peer_col}
             WHERE e.{this_col} = (SELECT id FROM nodes WHERE rowid = ?1)
             ORDER BY e.{peer_col}, e.kind, {line}",
            line = self.edge_line_col,
            meta = self.edge_meta_col,
        );
        let mut stmt = self.conn.prepare_cached(&sql)?;
        let rows = stmt.query_map([i64::from(rowid)], |r| {
            let kind_str: String = r.get(1)?;
            let metadata_json: Option<String> = r.get(3)?;
            Ok(LegacyAdjacentRow {
                peer_rowid: u32::try_from(r.get::<_, i64>(0)?).unwrap_or(0),
                kind: parse_edge_kind(&kind_str),
                line: u32::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                flags: legacy_edge_flags(metadata_json.as_deref()),
                metadata_json,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            let row = row?;
            if row.peer_rowid != 0 {
                out.push(row);
            }
        }
        Ok(out)
    }

    /// Legacy `file_content_fts MATCH` hits as `(file_path, bm25)`, best (lowest) bm25
    /// first. Empty when the table is absent or the expression is rejected.
    pub fn file_content_search(&self, match_expr: &str, limit: usize) -> Result<Vec<(String, f64)>> {
        if !self.has_file_content_fts || match_expr.trim().is_empty() {
            return Ok(Vec::new());
        }
        let Ok(mut stmt) = self.conn.prepare_cached(
            "SELECT file_path, bm25(file_content_fts) FROM file_content_fts
             WHERE file_content_fts MATCH ?1 ORDER BY bm25(file_content_fts) LIMIT ?2",
        ) else {
            return Ok(Vec::new());
        };
        let Ok(rows) = stmt.query_map(rusqlite::params![match_expr, limit_i64(limit)], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?))
        }) else {
            return Ok(Vec::new());
        };
        Ok(rows.filter_map(std::result::Result::ok).collect())
    }

    /// Nodes whose `lower(name)` starts with `lower_prefix` (uses `idx_nodes_lower_name`
    /// B-tree range seek, sub-ms even on 300K-node DBs).
    pub fn nodes_by_lower_name_prefix(
        &self,
        lower_prefix: &str,
        limit: usize,
    ) -> Result<Vec<LegacyNodeRecord>> {
        if lower_prefix.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let Some(upper) = next_prefix_upper_bound(lower_prefix) else {
            return Ok(Vec::new());
        };
        self.query_nodes(
            "WHERE lower(n.name) >= ?1 AND lower(n.name) < ?2 LIMIT ?3",
            rusqlite::params![lower_prefix, upper, limit_i64(limit)],
        )
    }

    /// Nodes matching a `*`/`?` glob translated to ASCII case-insensitive `LIKE`.
    /// Caller should still run exact `glob_match` on `name`/`qualified_name`.
    pub fn nodes_matching_glob(&self, glob_lower: &str) -> Result<Vec<LegacyNodeRecord>> {
        let mut pat = String::with_capacity(glob_lower.len() + 4);
        for ch in glob_lower.chars() {
            match ch {
                '*' => pat.push('%'),
                '?' => pat.push('_'),
                '\\' | '%' | '_' => {
                    pat.push('\\');
                    pat.push(ch);
                }
                _ => pat.push(ch),
            }
        }
        self.query_nodes(
            "WHERE n.name LIKE ?1 ESCAPE '\\' OR n.qualified_name LIKE ?1 ESCAPE '\\' ORDER BY n.rowid",
            [pat],
        )
    }

    /// Rowids of all nodes with `is_exported != 0`.
    pub fn rowids_by_exported(&self) -> Result<Vec<u32>> {
        if !self.has_is_exported {
            return Ok(Vec::new());
        }
        self.query_rowids(
            "SELECT rowid FROM nodes WHERE CAST(COALESCE(is_exported, 0) AS INTEGER) != 0 ORDER BY rowid",
            [],
        )
    }

    /// Rowids of entrypoint nodes (`kind = 'route'` or `(kind = 'function' AND name = 'main')`).
    pub fn rowids_by_entrypoint(&self) -> Result<Vec<u32>> {
        let mut out = self.rowids_by_kind(&["route", "Route"])?;
        out.extend(self.query_rowids(
            "SELECT rowid FROM nodes WHERE lower(name) = 'main' AND lower(kind) = 'function'",
            [],
        )?);
        out.sort_unstable();
        out.dedup();
        Ok(out)
    }

    /// Rowids of nodes whose `language` matches `lang_name` (case-insensitive, index-backed).
    pub fn rowids_by_language(&self, lang_name: &str) -> Result<Vec<u32>> {
        if lang_name.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = self.query_rowids(
            "SELECT rowid FROM nodes WHERE language = ?1",
            [lang_name],
        )?;
        if out.is_empty() {
            out = self.query_rowids(
                "SELECT rowid FROM nodes WHERE lower(COALESCE(language, 'unknown')) = ?1",
                [lang_name.to_ascii_lowercase()],
            )?;
        }
        out.sort_unstable();
        Ok(out)
    }

    /// Rowids of all nodes belonging to any file path in `paths`.
    /// Uses `idx_nodes_file_line` point seeks when `paths` is small, or one covering
    /// index scan over `idx_nodes_file_line` when `paths` is large.
    pub fn rowids_in_file_paths(&self, paths: &HashSet<String>) -> Result<Vec<u32>> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        if paths.len() <= 256 {
            let mut stmt = self
                .conn
                .prepare_cached("SELECT rowid FROM nodes WHERE file_path = ?1")?;
            for p in paths {
                let rows = stmt.query_map([p], |r| r.get::<_, i64>(0))?;
                for row in rows {
                    if let Ok(v) = u32::try_from(row?) {
                        out.push(v);
                    }
                }
            }
        } else {
            let mut stmt = self
                .conn
                .prepare_cached("SELECT rowid, file_path FROM nodes")?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows {
                let (rowid, fp) = row?;
                if paths.contains(&fp) {
                    if let Ok(v) = u32::try_from(rowid) {
                        out.push(v);
                    }
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        Ok(out)
    }

    /// Read all directed edges from the legacy database, mapped to `pano-core` [`EdgeKind`].
    pub fn read_edges(&self) -> Result<Vec<LegacyEdgeRecord>> {
        if !table_exists(&self.conn, "edges")? {
            return Ok(Vec::new());
        }
        let cols = table_columns(&self.conn, "edges")?;
        let line_col = if cols.iter().any(|c| c == "line") {
            "CAST(COALESCE(line, 0) AS INTEGER)"
        } else {
            "0"
        };
        let meta_col = if cols.iter().any(|c| c == "metadata") {
            "metadata"
        } else {
            "NULL"
        };

        let sql = format!(
            "SELECT source, target, kind, {line_col}, {meta_col} FROM edges ORDER BY source, target, kind"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], |r| {
            let kind_str: String = r.get(2)?;
            let metadata_json: Option<String> = r.get(4)?;
            Ok(LegacyEdgeRecord {
                source_legacy_id: r.get(0)?,
                target_legacy_id: r.get(1)?,
                kind: parse_edge_kind(&kind_str),
                line: u32::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
                flags: legacy_edge_flags(metadata_json.as_deref()),
                metadata_json,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

/// Map a legacy `nodes.kind` string to [`NodeKind`] (unknown kinds become `Function`).
#[must_use]
pub fn parse_node_kind(kind: &str) -> NodeKind {
    NodeKind::from_str(&kind.to_ascii_lowercase()).unwrap_or(NodeKind::Function)
}

fn parse_edge_kind(kind: &str) -> EdgeKind {
    EdgeKind::from_str(&kind.to_ascii_lowercase()).unwrap_or(EdgeKind::References)
}

/// Edge flags derived from a legacy `edges.metadata` JSON blob.
#[must_use]
pub fn legacy_edge_flags(metadata_json: Option<&str>) -> EdgeFlags {
    let mut flags = EdgeFlags::NONE;
    if let Some(meta) = metadata_json {
        let is_cross_tier = meta.contains("tier-synthesizer")
            || meta.contains("\"tier\"")
            || meta.contains("\"channel\"")
            || meta.contains("\"http-client\"")
            || meta.contains("\"queue-job\"")
            || meta.contains("\"event-bus\"");
        if meta.contains("synthesized")
            || meta.contains("synthBy")
            || meta.contains("synth_by")
            || is_cross_tier
        {
            flags.insert(EdgeFlags::SYNTHESIZED);
        }
        if is_cross_tier {
            flags.insert(EdgeFlags::CROSS_TIER);
        }
    }
    flags
}

fn limit_i64(limit: usize) -> i64 {
    i64::try_from(limit).unwrap_or(i64::MAX)
}

/// `%needle%` with `\`, `%`, `_` escaped for `LIKE ... ESCAPE '\'`.
fn like_contains(needle: &str) -> String {
    let mut s = String::with_capacity(needle.len() + 2);
    s.push('%');
    for ch in needle.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            s.push('\\');
        }
        s.push(ch);
    }
    s.push('%');
    s
}

/// `SELECT` list (alias `n`) tolerant of older legacy column sets; REAL-typed integer
/// columns are `CAST` to `INTEGER`.
fn build_node_cols(cols: &[String]) -> String {
    let has = |c: &str| cols.iter().any(|x| x == c);
    let qname = if has("qualified_name") {
        "COALESCE(n.qualified_name, n.name)"
    } else {
        "n.name"
    };
    let lang = if has("language") {
        "COALESCE(n.language, 'unknown')"
    } else {
        "'unknown'"
    };
    let start_col = if has("start_column") {
        "CAST(COALESCE(n.start_column, 0) AS INTEGER)"
    } else if has("start_col") {
        "CAST(COALESCE(n.start_col, 0) AS INTEGER)"
    } else {
        "0"
    };
    let end_col = if has("end_column") {
        "CAST(COALESCE(n.end_column, 0) AS INTEGER)"
    } else if has("end_col") {
        "CAST(COALESCE(n.end_col, 0) AS INTEGER)"
    } else {
        "0"
    };
    let flag = |c: &str| {
        if has(c) {
            format!("CAST(COALESCE(n.{c}, 0) AS INTEGER)")
        } else {
            "0".to_string()
        }
    };
    let opt = |c: &str| if has(c) { format!("n.{c}") } else { "NULL".to_string() };
    format!(
        "n.rowid, n.id, n.kind, n.name, {qname}, n.file_path, {lang},
         CAST(COALESCE(n.start_line, 0) AS INTEGER), CAST(COALESCE(n.end_line, 0) AS INTEGER),
         {start_col}, {end_col}, {doc}, {sig}, {exp}, {asy}, {sta}",
        doc = opt("docstring"),
        sig = opt("signature"),
        exp = flag("is_exported"),
        asy = flag("is_async"),
        sta = flag("is_static"),
    )
}

fn map_node_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<LegacyNodeRecord> {
    let kind_str: String = r.get(2)?;
    Ok(LegacyNodeRecord {
        rowid: u32::try_from(r.get::<_, i64>(0)?).unwrap_or(0),
        legacy_id: r.get(1)?,
        kind: parse_node_kind(&kind_str),
        name: r.get(3)?,
        qualified_name: r.get(4)?,
        file_path: r.get(5)?,
        language: r.get(6)?,
        start_line: u32::try_from(r.get::<_, i64>(7)?).unwrap_or(0),
        end_line: u32::try_from(r.get::<_, i64>(8)?).unwrap_or(0),
        start_col: u16::try_from(r.get::<_, i64>(9)?).unwrap_or(0),
        end_col: u16::try_from(r.get::<_, i64>(10)?).unwrap_or(0),
        docstring: r.get(11)?,
        signature: r.get(12)?,
        is_exported: r.get::<_, i64>(13)? != 0,
        is_async: r.get::<_, i64>(14)? != 0,
        is_static: r.get::<_, i64>(15)? != 0,
    })
}

/// Compute the exclusive upper bound for a UTF-8 prefix range (`col >= prefix AND col < upper`).
fn next_prefix_upper_bound(prefix: &str) -> Option<String> {
    let mut chars: Vec<char> = prefix.chars().collect();
    while let Some(last) = chars.pop() {
        let next_u32 = u32::from(last).checked_add(1)?;
        if let Some(next_ch) = char::from_u32(next_u32) {
            chars.push(next_ch);
            return Some(chars.into_iter().collect());
        }
    }
    None
}

fn detect_legacy_schema(conn: &Connection) -> Result<Option<u32>> {
    if !table_exists(conn, "nodes")? {
        return Ok(None);
    }

    // Check whether `nodes` has a TEXT `id` column (legacy) vs integer `nid` (D1).
    let mut has_text_id = false;
    let mut has_nid = false;
    {
        let mut stmt = conn.prepare("PRAGMA table_info(nodes)")?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(1)?, r.get::<_, String>(2)?))
        })?;
        for row in rows {
            let (name, col_type) = row?;
            if name.eq_ignore_ascii_case("id") && col_type.to_ascii_uppercase().contains("TEXT") {
                has_text_id = true;
            }
            if name.eq_ignore_ascii_case("nid") {
                has_nid = true;
            }
        }
    }

    if !has_text_id || has_nid {
        return Ok(None);
    }

    let ver = if table_exists(conn, "schema_versions")? {
        conn.query_row(
            "SELECT CAST(MAX(version) AS INTEGER) FROM schema_versions",
            [],
            |r| r.get::<_, Option<i64>>(0),
        )
        .optional()?
        .flatten()
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0)
    } else {
        0
    };

    if ver <= MAX_LEGACY_V18_SCHEMA_VER {
        Ok(Some(ver))
    } else {
        Ok(None)
    }
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type IN ('table', 'view') AND name = ?1 LIMIT 1",
            [table],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

fn table_columns(conn: &Connection, table: &str) -> Result<Vec<String>> {
    let sql = format!("PRAGMA table_info({table})");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
    let mut cols = Vec::new();
    for row in rows {
        cols.push(row?);
    }
    Ok(cols)
}
