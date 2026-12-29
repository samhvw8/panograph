//! D1 hybrid storage engine (`pano-storage`).
//!
//! Combines bundled SQLite (`panograph.db`) with immutable 64-byte-aligned
//! `mmap` snapshots (`graph.cg`), incremental deltas (`delta.cg`), stacked
//! worktree overlays (`overlay.{db,cg}`), `0444`/`0555` read-only fallback,
//! legacy `v18` `.codegraph/codegraph.db` read-only compatibility, portable
//! commit-keyed snapshot bundles, and versioned migrations.
//!
//! Architectural invariant: strictly synchronous — zero `tokio`, `hyper`, or `axum`.

pub mod cg_format;
pub mod db;
pub mod legacy_v18;
pub mod manifest;
pub mod migrate;
pub mod overlay;
pub mod portable;
pub mod telemetry;

use thiserror::Error;

pub use cg_format::{
    AdjacentEdge, BitmapTag, CgSnapshot, CgSnapshotBuilder, ContractPostingInput, CsrEdgeInput,
    DELTA_MAGIC, ENDIAN_MARKER, FLAG_HAS_OBSERVED, FLAG_IS_DELTA, FLAG_IS_OVERLAY,
    FLAG_IS_PORTABLE, FLAG_SHA256_COMMIT_OID, GRAPH_MAGIC, GraphHeader, HEADER_SIZE,
    NODE_FLAG_DEFAULT_EXPORT, NODE_FLAG_MACRO_HEAVY, NODE_FLAG_VALIDATED_MAY,
    NODE_FLAG_VALIDATED_MUST, NodeRecord, SECTION_ALIGN, SectionDescriptor, SectionKind,
    SnapshotBuildInput, pack_kind_flags, pack_line_conf, split_identifier_segments,
    unpack_kind_flags, unpack_line_conf,
};
pub use db::{
    CANONICAL_META_KEYS, ContractRecord, DbOpenMode, EdgeMetaRecord, EdgeRow, FileBm25Stats,
    FileRecord, NodeRow, ObservedEdgeRecord, PackageRecord, PanoDb, RoOpenOptions,
    UnresolvedRefRecord, open_db_ro, open_db_rw,
};
pub use legacy_v18::{
    LegacyEdgeRecord, LegacyFileRecord, LegacyIndexSummary, LegacyNodeRecord, LegacyV18Store,
    is_legacy_v18_db,
};
pub use manifest::{
    CurrentManifest, DualRootMapper, OVERLAY_META_FILE, OverlayEdgeMeta, OverlayMeta,
    ShadowRebuildSession, WorktreeManifest, WriteLock, ensure_index_dir, gc_old_snapshots,
    guard_write_access, pin_worktree_base, pin_worktree_delta,
};
pub use migrate::{
    MigrateOptions, MigrateOutcome, MigrationRunner, SqliteMigrationStep, backup_file_timestamped,
};
pub use overlay::{DeltaGraph, DeltaGraphBuilder, StackedGraph};
pub use portable::{
    PortableBundleMetadata, PortablePackOptions, PortableUnpackOptions, pack_portable_snapshot,
    unpack_portable_snapshot,
};
pub use telemetry::{
    OpStats, TelemetryBatcher, TelemetrySummary, USAGE_LOG_FILE, USAGE_PREV_FILE, ZeroHitEntry,
    analyze_telemetry, append_telemetry_bytes, clear_telemetry_files,
    env_telemetry_enabled_override, is_telemetry_enabled, now_unix_secs, read_telemetry_events,
    record_event_direct, record_event_to_dir, resolve_telemetry_dir, serialize_event_line,
    telemetry_disk_bytes,
};

/// Current binary format version for `graph.cg` / `delta.cg`.
pub const CG_FORMAT_VERSION: u32 = pano_core::CURRENT_CG_FORMAT_VER;

/// Current SQLite schema version for `panograph.db`.
pub const DB_SCHEMA_VERSION: u32 = pano_core::CURRENT_DB_SCHEMA_VER;

/// Errors surfaced by the D1 storage layer.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("corrupt graph snapshot: {0}")]
    CorruptGraph(String),

    #[error(
        "unsupported newer index: requires pano >= {required_min_ver} (current {current_ver}); run `{upgrade_cmd}`"
    )]
    UnsupportedNewerIndex {
        required_min_ver: String,
        current_ver: String,
        upgrade_cmd: String,
    },

    #[error("snapshot pairing mismatch: {0}")]
    SnapshotMismatch(String),

    #[error("write lock already held on {path}")]
    LockHeld { path: String },

    #[error("read-only storage error: {0}")]
    ReadOnly(String),

    #[error("legacy v18 error: {0}")]
    Legacy(String),

    #[error("migration error: {0}")]
    Migration(String),

    #[error("portable snapshot error: {0}")]
    Portable(String),

    #[error(transparent)]
    PathValidation(#[from] pano_core::PathValidationError),

    #[error(transparent)]
    Version(#[from] pano_core::VersionError),

    #[error(transparent)]
    Config(#[from] pano_core::ConfigError),

    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("toml parse error: {0}")]
    TomlDe(#[from] toml::de::Error),

    #[error("toml serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),

    #[error("fst error: {0}")]
    Fst(#[from] fst::Error),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias for `pano-storage`.
pub type Result<T> = std::result::Result<T, StorageError>;
