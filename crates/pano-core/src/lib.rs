//! Pure domain types, deterministic semantic-hash IDs, version-lock, config resolution,
//! and `pano.v1` JSON output envelope for Panograph (`pano-core`).
//!
//! Zero filesystem I/O and zero async dependencies by architectural invariant.

pub mod config;
pub mod envelope;
pub mod id;
pub mod telemetry;
pub mod types;
pub mod version;

use thiserror::Error;

pub use config::{
    CliOverrides, ConfigError, CURRENT_TOML_SCHEMA_VERSION, DEFAULT_TELEMETRY_FLUSH_INTERVAL_SECS,
    DEFAULT_TELEMETRY_MAX_BYTES, DaemonConfig, DaemonMode, DaemonOptOutReason, DaemonOverride,
    EffectiveConfig, EnvOverrides, IgnoreConfig, IgnoreOverride, IndexConfig, IndexOverride,
    McpConfig, McpTransport, ProjectConfig, RemoteConfig, RemoteMode, RemoteOverride,
    TelemetryConfig, TelemetryOverride, TomlIndexMode, UserConfig, parse_toml_index_mode,
    validate_toml_schema_version,
};
pub use telemetry::{
    MAX_TELEMETRY_QUERY_CHARS, TELEMETRY_SCHEMA_VERSION, TelemetryEvent, extract_query_predicates,
    repo_telemetry_tag, scrub_telemetry_query,
};
pub use envelope::{Freshness, FreshnessMode, PanoEnvelope};
pub use id::{
    AllocatedNodeId, BatchNodeInput, IdNamespace, NodeIdAllocator, candidate_node_id,
    semantic_hash_128,
};
pub use types::{
    CallKind, ContractKind, EdgeFlags, EdgeKind, FileId, NodeId, NodeKind, PackageId,
    PathValidationError, ProvenanceTier, Span, validate_package_root_path, validate_repo_rel_path,
};
pub use version::{
    CURRENT_CG_FORMAT_VER, CURRENT_CLI_JSON_VER, CURRENT_DB_SCHEMA_VER,
    CURRENT_EXTRACTOR_ABI_VER, CURRENT_FRAMEWORK_DSL_VER, CURRENT_MCP_SCHEMA_VER,
    CURRENT_MIN_READER_VER, MigrationAction, MigrationPlan, MigrationRegistry, MigrationStep,
    SemVer, UPGRADE_COMMAND, UpgradeClass, VersionEnvelope, VersionError, classify_upgrade,
    classify_upgrade_with_breaking_db_floor,
};

/// Top-level domain error enum shared across Panograph crates.
#[derive(Debug, Error)]
pub enum PanoError {
    #[error(transparent)]
    PathValidation(#[from] PathValidationError),

    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error(transparent)]
    Version(#[from] VersionError),
}
