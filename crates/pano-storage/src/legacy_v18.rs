//! Strict read-only compatibility adapter for legacy `.codegraph/codegraph.db` (`v18`).
//!
//! Guarantees:
//! - Always opens strictly read-only (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`)
//!   using the exact `0444`/`0555` fallback protocol from [`crate::db`].
//! - Never runs migrations, never writes WAL frames, and never creates files in `.codegraph/`.
//! - Maps legacy TEXT-keyed `nodes`, `edges`, and `files` into `pano-core` domain structs
//!   for read-only queries and non-destructive `pano migrate`.

use std::path::{Path, PathBuf};
use std::str::FromStr;

use pano_core::{EdgeFlags, EdgeKind, NodeKind};
use rusqlite::{Connection, OptionalExtension};

use crate::db::{DbOpenMode, RoOpenOptions, open_legacy_sqlite_ro};
use crate::{Result, StorageError};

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

/// Strict read-only reader over a legacy `.codegraph/codegraph.db` (`<= v18`).
pub struct LegacyV18Store {
    conn: Connection,
    open_mode: DbOpenMode,
    source_path: PathBuf,
    schema_version: u32,
}

/// Inspect a SQLite database strictly read-only to determine whether it is a legacy `v18`
/// `.codegraph/codegraph.db` (TEXT `nodes.id` column and `schema_versions <= 18`).
pub fn is_legacy_v18_db(path: &Path, opts: &RoOpenOptions) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    let (conn, _mode) = open_legacy_sqlite_ro(path, opts)?;
    detect_legacy_schema(&conn).map(|ver| ver.is_some())
}

impl LegacyV18Store {
    /// Open a legacy `.codegraph/codegraph.db` strictly read-only.
    ///
    /// Rejects non-legacy databases (e.g. D1 `panograph.db` where `nodes` uses integer `nid`).
    pub fn open(path: &Path, opts: &RoOpenOptions) -> Result<Self> {
        let (conn, open_mode) = open_legacy_sqlite_ro(path, opts)?;
        let Some(schema_version) = detect_legacy_schema(&conn)? else {
            return Err(StorageError::Legacy(format!(
                "{} is not a legacy <= v18 codegraph database",
                path.display()
            )));
        };

        Ok(Self {
            conn,
            open_mode,
            source_path: path.to_path_buf(),
            schema_version,
        })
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
        let cols = table_columns(&self.conn, "nodes")?;
        let qname_col = if cols.iter().any(|c| c == "qualified_name") {
            "COALESCE(qualified_name, name)"
        } else {
            "name"
        };
        let lang_col = if cols.iter().any(|c| c == "language") {
            "COALESCE(language, 'unknown')"
        } else {
            "'unknown'"
        };
        let start_col_expr = if cols.iter().any(|c| c == "start_column") {
            "CAST(COALESCE(start_column, 0) AS INTEGER)"
        } else if cols.iter().any(|c| c == "start_col") {
            "CAST(COALESCE(start_col, 0) AS INTEGER)"
        } else {
            "0"
        };
        let end_col_expr = if cols.iter().any(|c| c == "end_column") {
            "CAST(COALESCE(end_column, 0) AS INTEGER)"
        } else if cols.iter().any(|c| c == "end_col") {
            "CAST(COALESCE(end_col, 0) AS INTEGER)"
        } else {
            "0"
        };
        let doc_expr = if cols.iter().any(|c| c == "docstring") {
            "docstring"
        } else {
            "NULL"
        };
        let sig_expr = if cols.iter().any(|c| c == "signature") {
            "signature"
        } else {
            "NULL"
        };
        let exp_expr = if cols.iter().any(|c| c == "is_exported") {
            "CAST(COALESCE(is_exported, 0) AS INTEGER)"
        } else {
            "0"
        };
        let async_expr = if cols.iter().any(|c| c == "is_async") {
            "CAST(COALESCE(is_async, 0) AS INTEGER)"
        } else {
            "0"
        };
        let static_expr = if cols.iter().any(|c| c == "is_static") {
            "CAST(COALESCE(is_static, 0) AS INTEGER)"
        } else {
            "0"
        };

        let sql = format!(
            "SELECT rowid, id, kind, name, {qname_col}, file_path, {lang_col},
                    CAST(COALESCE(start_line, 0) AS INTEGER), CAST(COALESCE(end_line, 0) AS INTEGER),
                    {start_col_expr}, {end_col_expr}, {doc_expr}, {sig_expr},
                    {exp_expr}, {async_expr}, {static_expr}
             FROM nodes
             ORDER BY rowid ASC"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], |r| {
            let kind_str: String = r.get(2)?;
            let kind = NodeKind::from_str(&kind_str.to_ascii_lowercase())
                .unwrap_or(NodeKind::Function);
            Ok(LegacyNodeRecord {
                rowid: u32::try_from(r.get::<_, i64>(0)?).unwrap_or(0),
                legacy_id: r.get(1)?,
                kind,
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
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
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
            let kind = EdgeKind::from_str(&kind_str.to_ascii_lowercase())
                .unwrap_or(EdgeKind::References);
            let metadata_json: Option<String> = r.get(4)?;
            let mut flags = EdgeFlags::NONE;
            if let Some(meta) = &metadata_json {
                if meta.contains("synthesized") || meta.contains("synthBy") {
                    flags.insert(EdgeFlags::SYNTHESIZED);
                }
                if meta.contains("tier") || meta.contains("channel") {
                    flags.insert(EdgeFlags::CROSS_TIER);
                }
            }
            Ok(LegacyEdgeRecord {
                source_legacy_id: r.get(0)?,
                target_legacy_id: r.get(1)?,
                kind,
                line: u32::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
                flags,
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
