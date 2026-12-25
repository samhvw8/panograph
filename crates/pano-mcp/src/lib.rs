//! Dual-transport MCP server (`stdio` + `SSE`/Streamable HTTP), `/v1/*` remote
//! endpoints, and opt-in standing pre-warmer (`pano-mcp`).
//!
//! Architectural invariant: this is the sole library crate permitted to link
//! `tokio`, `hyper`, `axum`, or `notify`. Sync CLI crates (`pano-query`, `pano-resolve`,
//! `pano-storage`, `panograph` default binary) remain strictly zero-`tokio`.

#![deny(clippy::all)]

pub mod daemon;
pub mod http_sse;
pub mod protocol;
pub mod stdio;

use std::path::PathBuf;

use pano_core::DaemonOptOutReason;
use thiserror::Error;

pub use daemon::{
    DaemonHandle, DaemonOptions, DaemonRepoStatus, DaemonStatus, default_runtime_dir,
    read_daemon_status, start_daemon, stop_daemon,
};
pub use http_sse::{
    DEFAULT_EVENT_BUFFER_SIZE, DEFAULT_HEARTBEAT_SECS, HttpServerConfig, HttpServerHandle,
    IndexReadyEvent, V1QueryRequest, bind_http_server, constant_time_token_eq, is_allowed_host,
    is_allowed_origin, parse_and_validate_bind_addr, serve_http,
};
pub use protocol::{
    JsonRpcError, JsonRpcRequest, JsonRpcResponse, MCP_PROTOCOL_VERSION, McpServerOptions,
    McpServerState, RepoPool, SERVER_INSTRUCTIONS, ToolCallResult,
};
pub use stdio::{run_stdio, run_stdio_blocking, run_stdio_with_io};

/// Default loopback bind address for SSE/Streamable HTTP and `/v1/*` endpoints.
pub const DEFAULT_SSE_LISTEN: &str = pano_core::config::DEFAULT_MCP_SSE_LISTEN;

/// Current MCP tool schema version (`pano_query`, `pano_impact`, `pano_audit`).
pub const MCP_SCHEMA_VERSION: &str = pano_core::CURRENT_MCP_SCHEMA_VER;

/// Errors surfaced by the async MCP, HTTP/SSE, and daemon transport boundary.
#[derive(Debug, Error)]
pub enum McpError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("query error: {0}")]
    Query(#[from] pano_query::QueryError),

    #[error("resolve error: {0}")]
    Resolve(#[from] pano_resolve::ResolveError),

    #[error("storage error: {0}")]
    Storage(#[from] pano_storage::StorageError),

    #[error("workspace error: {0}")]
    Workspace(#[from] pano_workspace::WorkspaceError),

    #[error("config error: {0}")]
    Config(#[from] pano_core::ConfigError),

    #[error("path validation error: {0}")]
    PathValidation(#[from] pano_core::PathValidationError),

    #[error("E302: refused path '{path}': {reason}")]
    PathRefusal { path: String, reason: String },

    #[error(
        "refusing non-loopback bind address '{addr}': pass BOTH --allow-remote AND --token <TOKEN> to expose HTTP/SSE beyond loopback"
    )]
    NonLoopbackRefused { addr: String },

    #[error("invalid bind address '{addr}': {reason}")]
    InvalidBindAddr { addr: String, reason: String },

    #[error("daemon is disabled ({reason})")]
    DaemonDisabled {
        reason: String,
        opt_out: Option<DaemonOptOutReason>,
    },

    #[error("file watcher error: {0}")]
    Watcher(String),

    #[error("invalid parameters: {0}")]
    InvalidParams(String),

    #[error("http server error: {0}")]
    Http(String),

    #[error("port file error at '{}': {reason}", path.display())]
    PortFile { path: PathBuf, reason: String },
}

/// Convenience result alias for `pano-mcp`.
pub type McpResult<T> = std::result::Result<T, McpError>;

/// Runs an async future inside a single-threaded `tokio` `current_thread` runtime.
pub fn run_current_thread<F, T>(future: F) -> McpResult<T>
where
    F: std::future::Future<Output = T>,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    Ok(rt.block_on(future))
}
