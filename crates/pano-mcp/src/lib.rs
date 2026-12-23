//! Dual-transport MCP server (`stdio` + `SSE`/Streamable HTTP), `/v1/*` remote
//! endpoints, and opt-in standing pre-warmer (`pano-mcp`).
//!
//! This is the sole library crate permitted to link `tokio`, `hyper`, or `axum`.

use thiserror::Error;

/// Default loopback bind address for SSE/Streamable HTTP and `/v1/*` endpoints.
pub const DEFAULT_SSE_LISTEN: &str = "127.0.0.1:7521";

/// Current MCP tool schema version (`pano_query`, `pano_impact`, `pano_audit`).
pub const MCP_SCHEMA_VERSION: u32 = 1;

/// Errors surfaced by the async MCP/daemon transport boundary.
#[derive(Debug, Error)]
pub enum McpError {
    #[error("failed to initialize tokio current_thread runtime: {0}")]
    RuntimeInit(#[from] std::io::Error),
}

/// Runs a minimal `current_thread` runtime entry check for the async boundary.
pub fn run_current_thread<F: std::future::Future<Output = ()>>(future: F) -> Result<(), McpError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(future);
    Ok(())
}
