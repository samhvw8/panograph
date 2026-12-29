//! Monorepo discovery, 5-layer BurntSushi ignore engine, and pure-Rust git plumbing
//! (`pano-workspace`).
//!
//! Strictly synchronous: zero `tokio`, `hyper`, or `axum` dependencies.

pub mod git;
pub mod ignore_stack;
pub mod packages;

use std::path::PathBuf;

use thiserror::Error;

pub use git::{
    GitCheckout, RepoDiscovery, ResolvedIndex, compute_repo_fingerprint, discover_repo,
    discover_repo_with_ceiling, find_enclosing_umbrella, read_head_oid, resolve_index_root,
};
pub use ignore_stack::{
    DEFAULT_IGNORED_DIRS, IMMUTABLE_SAFETY_DIRS, IgnoreLayer, IgnoreProvenance, IgnoreSource,
    IgnoreStack, IgnoreStackOptions, LEGACY_CODEGRAPH_IGNORE, NestedRepoEntry, WalkResult,
};
pub use packages::{
    DiscoveredPackage, PackageEcosystem, discover_packages, discover_packages_for_umbrella,
};

/// Errors surfaced during repository discovery, package discovery, or ignore evaluation.
#[derive(Debug, Error)]
pub enum WorkspaceError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("ignore rule error: {0}")]
    Ignore(#[from] ignore::Error),

    #[error(transparent)]
    PathValidation(#[from] pano_core::PathValidationError),

    #[error("invalid .git pointer file at '{path}': {detail}")]
    InvalidGitFile { path: PathBuf, detail: String },
}
