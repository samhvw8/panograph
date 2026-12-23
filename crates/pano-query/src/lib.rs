//! Synchronous query engine, selector algebra, Phase 0 diagnostics facade, and output formatters
//! (`pano-query`).
//!
//! Strictly zero `tokio`, `hyper`, or `axum` dependencies.

pub mod config_loader;
pub mod diagnostics;

use thiserror::Error;

pub use config_loader::{
    LoadedConfig, default_user_config_path, load_effective_config, load_env_overrides,
};
pub use diagnostics::{
    CliIgnoreOptions, GraphHeaderStats, IndexState, LegacyCodegraphStatus, PanographIndexStatus,
    StatusReport, WhyIgnoredReport, WorktreeReport, status_report, why_ignored_report,
    worktree_report,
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
