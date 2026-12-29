//! Configuration file and environment loader for Panograph (`pano-query::config_loader`).
//!
//! Reads `~/.config/panograph/config.toml` (or `$XDG_CONFIG_HOME/panograph/config.toml`)
//! and `<repo_root>/.panograph/config.toml`, enforces `schema_version = 1`, reads
//! `PANO_*` environment overrides, and resolves [`EffectiveConfig`].

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use pano_core::{
    CURRENT_TOML_SCHEMA_VERSION, CliOverrides, EffectiveConfig, EnvOverrides, McpTransport,
    ProjectConfig, RemoteMode, UserConfig,
};
use serde::{Deserialize, Serialize};

use crate::{QueryError, Result};

/// Fully loaded configuration together with source file provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadedConfig {
    pub schema_version: u32,
    pub user_config_path: Option<String>,
    pub project_config_path: Option<String>,
    #[serde(default)]
    pub local_config_path: Option<String>,
    pub effective: EffectiveConfig,
}

/// Resolve the default user-global `config.toml` path (`$XDG_CONFIG_HOME/panograph/config.toml`
/// when set, falling back to `$HOME/.config/panograph/config.toml`).
#[must_use]
pub fn default_user_config_path() -> Option<PathBuf> {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            let xdg_path = PathBuf::from(trimmed).join("panograph/config.toml");
            if xdg_path.is_file() {
                return Some(xdg_path);
            }
            // If XDG is explicitly configured, prefer it when HOME fallback is also absent.
            if let Some(home) = home_dir() {
                let home_path = home.join(".config/panograph/config.toml");
                if home_path.is_file() {
                    return Some(home_path);
                }
            }
            return Some(xdg_path);
        }
    }
    home_dir().map(|h| h.join(".config/panograph/config.toml"))
}

/// Read Panograph environment variable overrides (`PANO_DAEMON`, `PANO_MCP_TRANSPORT`,
/// `PANO_MCP_SSE_LISTEN`, `PANO_REMOTE_URL`, `PANO_REMOTE_MODE`).
pub fn load_env_overrides() -> Result<EnvOverrides> {
    let pano_daemon = env::var("PANO_DAEMON")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let pano_telemetry = env::var("PANO_TELEMETRY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let pano_toml = env::var("PANO_TOML")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            env::var("PANO_INDEX_TOML")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });

    let mcp_transport = match env::var("PANO_MCP_TRANSPORT")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .as_deref()
    {
        None => None,
        Some("stdio") => Some(McpTransport::Stdio),
        Some("sse") => Some(McpTransport::Sse),
        Some(other) => {
            return Err(QueryError::InvalidEnvVar {
                name: "PANO_MCP_TRANSPORT".to_string(),
                value: other.to_string(),
                expected: "stdio|sse".to_string(),
            });
        }
    };

    let mcp_sse_listen = env::var("PANO_MCP_SSE_LISTEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let remote_url = env::var("PANO_REMOTE_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let remote_mode = match env::var("PANO_REMOTE_MODE")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .as_deref()
    {
        None => None,
        Some("hybrid") => Some(RemoteMode::Hybrid),
        Some("remote-only") => Some(RemoteMode::RemoteOnly),
        Some(other) => {
            return Err(QueryError::InvalidEnvVar {
                name: "PANO_REMOTE_MODE".to_string(),
                value: other.to_string(),
                expected: "hybrid|remote-only".to_string(),
            });
        }
    };

    Ok(EnvOverrides {
        pano_daemon,
        pano_telemetry,
        pano_toml,
        mcp_transport,
        mcp_sse_listen,
        remote_url,
        remote_mode,
    })
}

/// Load user-global + optional project TOML configs from disk and resolve [`EffectiveConfig`].
pub fn load_effective_config(
    repo_root: Option<&Path>,
    env_overrides: &EnvOverrides,
    cli_overrides: &CliOverrides,
) -> Result<LoadedConfig> {
    let mut user_config_path = None;
    let user = if let Some(path) = default_user_config_path()
        && path.is_file()
    {
        let raw = fs::read_to_string(&path)?;
        user_config_path = Some(path.display().to_string());
        UserConfig::from_toml_str(&raw)?
    } else {
        UserConfig::default()
    };

    let mut project_config_path = None;
    let project = if let Some(root) = repo_root {
        let path = root.join(".panograph/config.toml");
        if path.is_file() {
            let raw = fs::read_to_string(&path)?;
            project_config_path = Some(path.display().to_string());
            Some(ProjectConfig::from_toml_str(&raw)?)
        } else {
            None
        }
    } else {
        None
    };

    let mut local_config_path = None;
    let local = if let Some(root) = repo_root {
        let path = root.join(".panograph/config.local.toml");
        if path.is_file() {
            let raw = fs::read_to_string(&path)?;
            local_config_path = Some(path.display().to_string());
            Some(ProjectConfig::from_toml_str(&raw)?)
        } else {
            None
        }
    } else {
        None
    };

    let effective = EffectiveConfig::resolve_with_local(
        &user,
        project.as_ref(),
        local.as_ref(),
        env_overrides,
        cli_overrides,
    )?;

    Ok(LoadedConfig {
        schema_version: CURRENT_TOML_SCHEMA_VERSION,
        user_config_path,
        project_config_path,
        local_config_path,
        effective,
    })
}

fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}
