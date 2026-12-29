//! Configuration schemas (`UserConfig`, `ProjectConfig`, `EffectiveConfig`) and mandatory
//! `schema_version = 1` TOML validation (`pano-core::config`).
//!
//! Enforces the hard daemon opt-out precedence invariant:
//! `--no-daemon`, `PANO_DAEMON=0`/`off`, or user-global `[daemon] mode = "off"` ALWAYS win
//! over project-level `.panograph/config.toml`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::version::UPGRADE_COMMAND;

/// Required `schema_version` for `config.toml` and `.panograph/frameworks/*.toml`.
pub const CURRENT_TOML_SCHEMA_VERSION: u32 = 1;

/// Default user-global ignore file path.
pub const DEFAULT_GLOBAL_IGNORE_FILE: &str = "~/.config/panograph/ignore";

/// Default project-local ignore file name.
pub const DEFAULT_PROJECT_IGNORE_FILE: &str = ".panographignore";

/// Default loopback bind address for optional MCP SSE / Streamable HTTP mode.
pub const DEFAULT_MCP_SSE_LISTEN: &str = "127.0.0.1:7521";

/// Default idle self-exit TTL in seconds for `daemon.mode = "auto"` (15 minutes).
pub const DEFAULT_DAEMON_IDLE_TTL_SECS: u64 = 900;

/// Default maximum watched repositories for opt-in background daemon.
pub const DEFAULT_DAEMON_MAX_REPOS: usize = 8;

/// Default maximum active telemetry JSONL file size in bytes (2 MiB -> <= 4 MiB total ring).
pub const DEFAULT_TELEMETRY_MAX_BYTES: u64 = 2 * 1024 * 1024;

/// Default RAM batch flush interval in seconds for long-lived `pano mcp` and `pano daemon`.
pub const DEFAULT_TELEMETRY_FLUSH_INTERVAL_SECS: u64 = 60;

/// Errors returned during TOML schema validation or configuration resolution.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConfigError {
    #[error("failed to parse TOML: {message}")]
    TomlParse { message: String },

    #[error("missing required top-level `schema_version = 1` in TOML config")]
    MissingSchemaVersion,

    #[error("invalid `schema_version` value in TOML config: {detail}")]
    InvalidSchemaVersion { detail: String },

    #[error(
        "TOML schema_version {found} is newer than supported v{supported}; upgrade with `{upgrade_cmd}`"
    )]
    UnsupportedNewerSchemaVersion {
        found: u32,
        supported: u32,
        upgrade_cmd: String,
    },

    #[error("TOML schema_version {found} is older than current v{current}; run `pano migrate`")]
    OutdatedSchemaVersion { found: u32, current: u32 },

    #[error("invalid PANO_DAEMON environment value '{value}' (expected 0|off|false|auto|on|1)")]
    InvalidEnvDaemonValue { value: String },

    #[error("invalid PANO_TOML environment value '{value}' (expected all|mise_only|off)")]
    InvalidEnvTomlValue { value: String },
}

/// Validate the mandatory top-level `schema_version = 1` field on any Panograph TOML document
/// (`~/.config/panograph/config.toml`, `.panograph/config.toml`, or `.panograph/frameworks/*.toml`).
pub fn validate_toml_schema_version(raw_toml: &str) -> Result<u32, ConfigError> {
    let value: toml::Value = toml::from_str(raw_toml).map_err(|err| ConfigError::TomlParse {
        message: err.to_string(),
    })?;

    let table = value.as_table().ok_or(ConfigError::MissingSchemaVersion)?;
    let raw_ver = table
        .get("schema_version")
        .ok_or(ConfigError::MissingSchemaVersion)?;

    let int_ver = raw_ver
        .as_integer()
        .ok_or_else(|| ConfigError::InvalidSchemaVersion {
            detail: format!("expected positive integer, found {raw_ver}"),
        })?;

    if int_ver <= 0 {
        return Err(ConfigError::InvalidSchemaVersion {
            detail: format!("schema_version must be >= 1, found {int_ver}"),
        });
    }

    let ver = u32::try_from(int_ver).map_err(|_| ConfigError::InvalidSchemaVersion {
        detail: format!("schema_version out of u32 range: {int_ver}"),
    })?;

    if ver > CURRENT_TOML_SCHEMA_VERSION {
        return Err(ConfigError::UnsupportedNewerSchemaVersion {
            found: ver,
            supported: CURRENT_TOML_SCHEMA_VERSION,
            upgrade_cmd: UPGRADE_COMMAND.to_string(),
        });
    }

    if ver < CURRENT_TOML_SCHEMA_VERSION {
        return Err(ConfigError::OutdatedSchemaVersion {
            found: ver,
            current: CURRENT_TOML_SCHEMA_VERSION,
        });
    }

    Ok(ver)
}

/// Opt-in background daemon lifecycle mode (default: `Off`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DaemonMode {
    /// Zero standing processes, zero idle RAM (default).
    #[default]
    Off,
    /// Auto-spawn lightweight pre-warmer on heavy writes, self-exit after `idle_ttl_secs`.
    Auto,
    /// Persistent user-managed background pre-warmer.
    On,
}

/// MCP server transport selection (default: `Stdio`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum McpTransport {
    /// Parent-bound stdio JSON-RPC with zero open ports (default).
    #[default]
    Stdio,
    /// Loopback Streamable HTTP + SSE (`/mcp`, `/sse`, `/message`, `/v1/*`).
    Sse,
}

/// Remote snapshot / query execution mode (default: `Hybrid`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RemoteMode {
    /// Fetch remote commit snapshots when available, falling back to local indexing offline.
    #[default]
    Hybrid,
    /// Execute queries exclusively against the configured remote server.
    RemoteOnly,
}

/// `[daemon]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DaemonConfig {
    pub mode: DaemonMode,
    pub idle_ttl_secs: u64,
    pub max_repos: usize,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            mode: DaemonMode::Off,
            idle_ttl_secs: DEFAULT_DAEMON_IDLE_TTL_SECS,
            max_repos: DEFAULT_DAEMON_MAX_REPOS,
        }
    }
}

/// Controls which `.toml` files Panograph indexes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TomlIndexMode {
    /// Index all `.toml` files (default).
    #[default]
    All,
    /// Index only `mise` TOML files (`mise.toml`, `.mise.toml`, `mise.*.toml`, `mise/config.toml`).
    MiseOnly,
    /// Do not index any `.toml` files.
    Off,
}

impl TomlIndexMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::MiseOnly => "mise_only",
            Self::Off => "off",
        }
    }
}

/// Parse a `TomlIndexMode` value from config or environment strings.
pub fn parse_toml_index_mode(raw: &str) -> Result<TomlIndexMode, ConfigError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "all" | "1" | "true" | "yes" | "on" => Ok(TomlIndexMode::All),
        "mise_only" | "mise-only" | "mise" => Ok(TomlIndexMode::MiseOnly),
        "off" | "0" | "false" | "no" | "none" => Ok(TomlIndexMode::Off),
        _ => Err(ConfigError::InvalidEnvTomlValue {
            value: raw.to_string(),
        }),
    }
}

/// `[index]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct IndexConfig {
    pub toml: TomlIndexMode,
}

/// Optional project/local `[index]` overrides in `.panograph/config.toml` or `config.local.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexOverride {
    pub toml: Option<TomlIndexMode>,
}

/// `[ignore]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IgnoreConfig {
    pub respect_gitignore: bool,
    pub global_file: String,
    pub project_file: String,
    #[serde(default)]
    pub excludes: Vec<String>,
}

impl Default for IgnoreConfig {
    fn default() -> Self {
        Self {
            respect_gitignore: true,
            global_file: DEFAULT_GLOBAL_IGNORE_FILE.to_string(),
            project_file: DEFAULT_PROJECT_IGNORE_FILE.to_string(),
            excludes: Vec::new(),
        }
    }
}

/// `[telemetry]` configuration section (local-only SSD-safe JSONL usage telemetry).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryConfig {
    pub enabled: bool,
    pub max_bytes: u64,
    pub flush_interval_secs: u64,
    pub record_queries: bool,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_bytes: DEFAULT_TELEMETRY_MAX_BYTES,
            flush_interval_secs: DEFAULT_TELEMETRY_FLUSH_INTERVAL_SECS,
            record_queries: true,
        }
    }
}

/// Optional project-level `[telemetry]` overrides in `.panograph/config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryOverride {
    pub enabled: Option<bool>,
    pub max_bytes: Option<u64>,
    pub flush_interval_secs: Option<u64>,
    pub record_queries: Option<bool>,
}

/// `[mcp]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpConfig {
    pub transport: McpTransport,
    pub sse_listen: String,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            transport: McpTransport::Stdio,
            sse_listen: DEFAULT_MCP_SSE_LISTEN.to_string(),
        }
    }
}

/// `[remote]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RemoteConfig {
    pub url: Option<String>,
    pub mode: RemoteMode,
    pub token_env: Option<String>,
}

impl Default for RemoteConfig {
    fn default() -> Self {
        Self {
            url: None,
            mode: RemoteMode::Hybrid,
            token_env: None,
        }
    }
}

/// User-global configuration loaded from `~/.config/panograph/config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub daemon: DaemonConfig,
    #[serde(default)]
    pub ignore: IgnoreConfig,
    #[serde(default)]
    pub mcp: McpConfig,
    #[serde(default)]
    pub remote: RemoteConfig,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    #[serde(default)]
    pub index: IndexConfig,
}

impl Default for UserConfig {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_TOML_SCHEMA_VERSION,
            daemon: DaemonConfig::default(),
            ignore: IgnoreConfig::default(),
            mcp: McpConfig::default(),
            remote: RemoteConfig::default(),
            telemetry: TelemetryConfig::default(),
            index: IndexConfig::default(),
        }
    }
}

impl UserConfig {
    /// Parse and validate a user-global TOML configuration string.
    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        let _ = validate_toml_schema_version(raw)?;
        toml::from_str(raw).map_err(|err| ConfigError::TomlParse {
            message: err.to_string(),
        })
    }
}

/// Optional project-level `[daemon]` overrides in `.panograph/config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonOverride {
    pub mode: Option<DaemonMode>,
    pub idle_ttl_secs: Option<u64>,
    pub max_repos: Option<usize>,
}

/// Optional project-level `[ignore]` overrides in `.panograph/config.toml` or `config.local.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnoreOverride {
    pub respect_gitignore: Option<bool>,
    pub global_file: Option<String>,
    pub project_file: Option<String>,
    pub excludes: Option<Vec<String>>,
}

/// Optional project-level `[remote]` overrides in `.panograph/config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteOverride {
    pub url: Option<String>,
    pub mode: Option<RemoteMode>,
    pub token_env: Option<String>,
}

/// Repository-local configuration loaded from `.panograph/config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub daemon: Option<DaemonOverride>,
    #[serde(default)]
    pub ignore: Option<IgnoreOverride>,
    #[serde(default)]
    pub remote: Option<RemoteOverride>,
    #[serde(default)]
    pub telemetry: Option<TelemetryOverride>,
    #[serde(default)]
    pub index: Option<IndexOverride>,
}

impl Default for ProjectConfig {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_TOML_SCHEMA_VERSION,
            daemon: None,
            ignore: None,
            remote: None,
            telemetry: None,
            index: None,
        }
    }
}

impl ProjectConfig {
    /// Parse and validate a project-local TOML configuration string.
    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        let _ = validate_toml_schema_version(raw)?;
        toml::from_str(raw).map_err(|err| ConfigError::TomlParse {
            message: err.to_string(),
        })
    }
}

/// Environment variable overrides passed into [`EffectiveConfig::resolve`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvOverrides {
    /// Raw value of `PANO_DAEMON` (e.g. `"0"`, `"off"`, `"false"`, `"auto"`, `"on"`, `"1"`).
    pub pano_daemon: Option<String>,
    /// Raw value of `PANO_TELEMETRY` (`"0"` / `"off"` disables local telemetry immediately).
    pub pano_telemetry: Option<String>,
    /// Raw value of `PANO_TOML` / `PANO_INDEX_TOML` (`all` | `mise_only` | `off`).
    pub pano_toml: Option<String>,
    pub mcp_transport: Option<McpTransport>,
    pub mcp_sse_listen: Option<String>,
    pub remote_url: Option<String>,
    pub remote_mode: Option<RemoteMode>,
}

/// One-shot CLI flag overrides passed into [`EffectiveConfig::resolve`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliOverrides {
    /// `--no-daemon` hard opt-out flag.
    pub no_daemon: bool,
    pub daemon_mode: Option<DaemonMode>,
    pub mcp_transport: Option<McpTransport>,
    pub mcp_sse_listen: Option<String>,
    pub remote_url: Option<String>,
    pub remote_mode: Option<RemoteMode>,
    pub ignore_files: Vec<String>,
    pub excludes: Vec<String>,
    pub no_ignore: bool,
    pub toml_mode: Option<TomlIndexMode>,
}

/// Explains why a hard opt-out locked `daemon.mode` to [`DaemonMode::Off`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonOptOutReason {
    CliNoDaemon,
    EnvPanoDaemonOff,
    UserGlobalOff,
}

/// Fully resolved configuration after applying user, project, environment, and CLI layers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveConfig {
    pub daemon: DaemonConfig,
    pub ignore: IgnoreConfig,
    pub mcp: McpConfig,
    pub remote: RemoteConfig,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    #[serde(default)]
    pub index: IndexConfig,
    pub cli_ignore_files: Vec<String>,
    pub cli_excludes: Vec<String>,
    pub no_ignore: bool,
    pub daemon_opt_out_reason: Option<DaemonOptOutReason>,
}

fn parse_env_daemon_mode(raw: &str) -> Result<DaemonMode, ConfigError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "off" | "false" | "no" => Ok(DaemonMode::Off),
        "auto" => Ok(DaemonMode::Auto),
        "1" | "on" | "true" | "yes" => Ok(DaemonMode::On),
        _ => Err(ConfigError::InvalidEnvDaemonValue {
            value: raw.to_string(),
        }),
    }
}

impl EffectiveConfig {
    /// Resolve effective runtime configuration with strict hard daemon opt-out precedence:
    ///
    /// 1. `--no-daemon` ALWAYS forces `DaemonMode::Off`.
    /// 2. `PANO_DAEMON=0` / `off` / `false` ALWAYS forces `DaemonMode::Off`.
    /// 3. User-global `[daemon] mode = "off"` ALWAYS blocks project `[daemon] mode` overrides.
    pub fn resolve(
        user: &UserConfig,
        project: Option<&ProjectConfig>,
        env_overrides: &EnvOverrides,
        cli_overrides: &CliOverrides,
    ) -> Result<Self, ConfigError> {
        Self::resolve_with_local(user, project, None, env_overrides, cli_overrides)
    }

    /// Resolve effective configuration with per-repo local overrides
    /// (`CLI > env > local (.panograph/config.local.toml) > project (.panograph/config.toml) > global > default`),
    /// preserving hard daemon opt-out precedence across both `project` and `local`.
    pub fn resolve_with_local(
        user: &UserConfig,
        project: Option<&ProjectConfig>,
        local: Option<&ProjectConfig>,
        env_overrides: &EnvOverrides,
        cli_overrides: &CliOverrides,
    ) -> Result<Self, ConfigError> {
        let mut daemon = user.daemon.clone();
        let mut ignore = user.ignore.clone();
        let mut mcp = user.mcp.clone();
        let mut remote = user.remote.clone();
        let mut telemetry = user.telemetry.clone();
        let mut index = user.index.clone();

        // Merge project then gitignored local overrides (except daemon.mode when user-global is Off).
        for layer in [project, local].into_iter().flatten() {
            if let Some(d) = &layer.daemon {
                if let Some(ttl) = d.idle_ttl_secs {
                    daemon.idle_ttl_secs = ttl;
                }
                if let Some(max_r) = d.max_repos {
                    daemon.max_repos = max_r;
                }
                if user.daemon.mode != DaemonMode::Off
                    && let Some(mode) = d.mode
                {
                    daemon.mode = mode;
                }
            }
            if let Some(ig) = &layer.ignore {
                if let Some(rg) = ig.respect_gitignore {
                    ignore.respect_gitignore = rg;
                }
                if let Some(gf) = &ig.global_file {
                    ignore.global_file = gf.clone();
                }
                if let Some(pf) = &ig.project_file {
                    ignore.project_file = pf.clone();
                }
                if let Some(ex) = &ig.excludes {
                    for pat in ex {
                        if !ignore.excludes.contains(pat) {
                            ignore.excludes.push(pat.clone());
                        }
                    }
                }
            }
            if let Some(rem) = &layer.remote {
                if let Some(url) = &rem.url {
                    remote.url = Some(url.clone());
                }
                if let Some(mode) = rem.mode {
                    remote.mode = mode;
                }
                if let Some(token_env) = &rem.token_env {
                    remote.token_env = Some(token_env.clone());
                }
            }
            if let Some(tel) = &layer.telemetry {
                if let Some(enabled) = tel.enabled {
                    // User-global `enabled = false` stays off unless explicitly overridden via env.
                    if user.telemetry.enabled {
                        telemetry.enabled = enabled;
                    }
                }
                if let Some(max_bytes) = tel.max_bytes {
                    telemetry.max_bytes = max_bytes;
                }
                if let Some(flush) = tel.flush_interval_secs {
                    telemetry.flush_interval_secs = flush;
                }
                if let Some(rq) = tel.record_queries {
                    telemetry.record_queries = rq;
                }
            }
            if let Some(idx) = &layer.index
                && let Some(toml_mode) = idx.toml
            {
                index.toml = toml_mode;
            }
        }

        // Parse env PANO_DAEMON if present.
        let env_daemon = match &env_overrides.pano_daemon {
            Some(raw) => Some(parse_env_daemon_mode(raw)?),
            None => None,
        };

        // Resolve hard daemon opt-out precedence.
        let daemon_opt_out_reason = if cli_overrides.no_daemon {
            daemon.mode = DaemonMode::Off;
            Some(DaemonOptOutReason::CliNoDaemon)
        } else if env_daemon == Some(DaemonMode::Off) {
            daemon.mode = DaemonMode::Off;
            Some(DaemonOptOutReason::EnvPanoDaemonOff)
        } else if user.daemon.mode == DaemonMode::Off {
            // User-global mode = "off" ALWAYS beats project config; only an explicit
            // user CLI/env opt-in can enable it for a single invocation, otherwise stay Off.
            if let Some(cli_mode) = cli_overrides.daemon_mode {
                daemon.mode = cli_mode;
                (cli_mode == DaemonMode::Off).then_some(DaemonOptOutReason::UserGlobalOff)
            } else if let Some(env_mode) = env_daemon {
                daemon.mode = env_mode;
                None
            } else {
                daemon.mode = DaemonMode::Off;
                Some(DaemonOptOutReason::UserGlobalOff)
            }
        } else {
            if let Some(env_mode) = env_daemon {
                daemon.mode = env_mode;
            }
            if let Some(cli_mode) = cli_overrides.daemon_mode {
                daemon.mode = cli_mode;
            }
            None
        };

        // MCP overrides: env -> cli.
        if let Some(t) = env_overrides.mcp_transport {
            mcp.transport = t;
        }
        if let Some(addr) = &env_overrides.mcp_sse_listen {
            mcp.sse_listen = addr.clone();
        }
        if let Some(t) = cli_overrides.mcp_transport {
            mcp.transport = t;
        }
        if let Some(addr) = &cli_overrides.mcp_sse_listen {
            mcp.sse_listen = addr.clone();
        }

        // Remote overrides: env -> cli.
        if let Some(url) = &env_overrides.remote_url {
            remote.url = Some(url.clone());
        }
        if let Some(mode) = env_overrides.remote_mode {
            remote.mode = mode;
        }
        if let Some(url) = &cli_overrides.remote_url {
            remote.url = Some(url.clone());
        }
        if let Some(mode) = cli_overrides.remote_mode {
            remote.mode = mode;
        }

        if let Some(raw_tel) = &env_overrides.pano_telemetry {
            match raw_tel.trim().to_ascii_lowercase().as_str() {
                "0" | "off" | "false" | "no" => telemetry.enabled = false,
                "1" | "on" | "true" | "yes" => telemetry.enabled = true,
                _ => {}
            }
        }

        if let Some(raw_toml) = &env_overrides.pano_toml {
            index.toml = parse_toml_index_mode(raw_toml)?;
        }
        if let Some(cli_toml) = cli_overrides.toml_mode {
            index.toml = cli_toml;
        }

        Ok(Self {
            daemon,
            ignore,
            mcp,
            remote,
            telemetry,
            index,
            cli_ignore_files: cli_overrides.ignore_files.clone(),
            cli_excludes: cli_overrides.excludes.clone(),
            no_ignore: cli_overrides.no_ignore,
            daemon_opt_out_reason,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_schema_version_validation_covers_config_and_frameworks() {
        assert_eq!(
            validate_toml_schema_version("schema_version = 1\n[daemon]\nmode = \"off\"\n").unwrap(),
            1
        );
        assert_eq!(
            validate_toml_schema_version(
                "schema_version = 1\n[framework]\nname = \"express\"\n"
            )
            .unwrap(),
            1
        );

        assert_eq!(
            validate_toml_schema_version("[daemon]\nmode = \"off\"\n"),
            Err(ConfigError::MissingSchemaVersion)
        );
        assert!(matches!(
            validate_toml_schema_version("schema_version = 0\n"),
            Err(ConfigError::InvalidSchemaVersion { .. })
        ));
        assert!(matches!(
            validate_toml_schema_version("schema_version = \"1\"\n"),
            Err(ConfigError::InvalidSchemaVersion { .. })
        ));
        assert_eq!(
            validate_toml_schema_version("schema_version = 2\n"),
            Err(ConfigError::UnsupportedNewerSchemaVersion {
                found: 2,
                supported: 1,
                upgrade_cmd: UPGRADE_COMMAND.to_string(),
            })
        );
    }

    #[test]
    fn user_config_defaults_and_parsing() {
        let cfg = UserConfig::from_toml_str("schema_version = 1\n").unwrap();
        assert_eq!(cfg.daemon.mode, DaemonMode::Off);
        assert_eq!(cfg.daemon.idle_ttl_secs, 900);
        assert_eq!(cfg.daemon.max_repos, 8);
        assert!(cfg.ignore.respect_gitignore);
        assert_eq!(cfg.ignore.global_file, "~/.config/panograph/ignore");
        assert_eq!(cfg.ignore.project_file, ".panographignore");
        assert_eq!(cfg.mcp.transport, McpTransport::Stdio);
        assert_eq!(cfg.mcp.sse_listen, "127.0.0.1:7521");
        assert_eq!(cfg.remote.url, None);
        assert_eq!(cfg.remote.mode, RemoteMode::Hybrid);
        assert_eq!(cfg.remote.token_env, None);

        let full_toml = r#"
schema_version = 1

[daemon]
mode = "auto"
idle_ttl_secs = 600
max_repos = 4

[ignore]
respect_gitignore = false
global_file = "/custom/ignore"
project_file = ".myignore"

[mcp]
transport = "sse"
sse_listen = "127.0.0.1:0"

[remote]
url = "https://pano.internal.example"
mode = "remote-only"
token_env = "PANO_REMOTE_TOKEN"
"#;
        let parsed = UserConfig::from_toml_str(full_toml).unwrap();
        assert_eq!(parsed.daemon.mode, DaemonMode::Auto);
        assert_eq!(parsed.daemon.idle_ttl_secs, 600);
        assert_eq!(parsed.daemon.max_repos, 4);
        assert!(!parsed.ignore.respect_gitignore);
        assert_eq!(parsed.mcp.transport, McpTransport::Sse);
        assert_eq!(parsed.remote.mode, RemoteMode::RemoteOnly);
        assert_eq!(
            parsed.remote.token_env.as_deref(),
            Some("PANO_REMOTE_TOKEN")
        );
    }

    #[test]
    fn hard_daemon_opt_out_precedence_always_wins() {
        let project_auto = ProjectConfig::from_toml_str(
            "schema_version = 1\n[daemon]\nmode = \"auto\"\n[ignore]\nrespect_gitignore = false\n",
        )
        .unwrap();
        let project_on = ProjectConfig::from_toml_str(
            "schema_version = 1\n[daemon]\nmode = \"on\"\n",
        )
        .unwrap();

        // 1. User-global mode = "off" beats project mode = "auto" and "on".
        let user_off = UserConfig::default();
        let eff1 = EffectiveConfig::resolve(
            &user_off,
            Some(&project_auto),
            &EnvOverrides::default(),
            &CliOverrides::default(),
        )
        .unwrap();
        assert_eq!(eff1.daemon.mode, DaemonMode::Off);
        assert_eq!(eff1.daemon_opt_out_reason, Some(DaemonOptOutReason::UserGlobalOff));
        assert!(!eff1.ignore.respect_gitignore);

        let eff2 = EffectiveConfig::resolve(
            &user_off,
            Some(&project_on),
            &EnvOverrides::default(),
            &CliOverrides::default(),
        )
        .unwrap();
        assert_eq!(eff2.daemon.mode, DaemonMode::Off);

        // 2. PANO_DAEMON=0 and PANO_DAEMON=off beat user=On and project=On.
        let mut user_on = UserConfig::default();
        user_on.daemon.mode = DaemonMode::On;

        for val in ["0", "off", "OFF", "false"] {
            let eff = EffectiveConfig::resolve(
                &user_on,
                Some(&project_on),
                &EnvOverrides {
                    pano_daemon: Some(val.to_string()),
                    ..Default::default()
                },
                &CliOverrides::default(),
            )
            .unwrap();
            assert_eq!(eff.daemon.mode, DaemonMode::Off, "failed for PANO_DAEMON={val}");
            assert_eq!(
                eff.daemon_opt_out_reason,
                Some(DaemonOptOutReason::EnvPanoDaemonOff)
            );
        }

        // 3. --no-daemon beats user=On, project=On, PANO_DAEMON=on, and even cli daemon_mode=On.
        let eff_cli = EffectiveConfig::resolve(
            &user_on,
            Some(&project_on),
            &EnvOverrides {
                pano_daemon: Some("on".to_string()),
                ..Default::default()
            },
            &CliOverrides {
                no_daemon: true,
                daemon_mode: Some(DaemonMode::On),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(eff_cli.daemon.mode, DaemonMode::Off);
        assert_eq!(
            eff_cli.daemon_opt_out_reason,
            Some(DaemonOptOutReason::CliNoDaemon)
        );

        // 4. When user opts in (Auto), project can refine to On.
        let mut user_auto = UserConfig::default();
        user_auto.daemon.mode = DaemonMode::Auto;
        let eff_opt_in = EffectiveConfig::resolve(
            &user_auto,
            Some(&project_on),
            &EnvOverrides::default(),
            &CliOverrides::default(),
        )
        .unwrap();
        assert_eq!(eff_opt_in.daemon.mode, DaemonMode::On);
        assert_eq!(eff_opt_in.daemon_opt_out_reason, None);
    }

    #[test]
    fn toml_index_mode_and_local_config_precedence() {
        assert_eq!(UserConfig::default().index.toml, TomlIndexMode::All);
        assert_eq!(parse_toml_index_mode("all").unwrap(), TomlIndexMode::All);
        assert_eq!(
            parse_toml_index_mode("mise_only").unwrap(),
            TomlIndexMode::MiseOnly
        );
        assert_eq!(
            parse_toml_index_mode("mise-only").unwrap(),
            TomlIndexMode::MiseOnly
        );
        assert_eq!(
            parse_toml_index_mode("mise").unwrap(),
            TomlIndexMode::MiseOnly
        );
        assert_eq!(parse_toml_index_mode("off").unwrap(), TomlIndexMode::Off);
        assert!(parse_toml_index_mode("bogus").is_err());

        let mut user = UserConfig::default();
        user.daemon.mode = DaemonMode::Off;
        user.index.toml = TomlIndexMode::All;

        let project = ProjectConfig::from_toml_str(
            "schema_version = 1\n[index]\ntoml = \"mise_only\"\n[ignore]\nexcludes = [\"gen/\"]\n",
        )
        .unwrap();
        let local = ProjectConfig::from_toml_str(
            "schema_version = 1\n[daemon]\nmode = \"on\"\n[index]\ntoml = \"off\"\n[ignore]\nexcludes = [\"scratch/\"]\n",
        )
        .unwrap();

        // Local overrides project for index.toml, merges excludes, but user-global daemon Off ALWAYS wins.
        let eff = EffectiveConfig::resolve_with_local(
            &user,
            Some(&project),
            Some(&local),
            &EnvOverrides::default(),
            &CliOverrides::default(),
        )
        .unwrap();
        assert_eq!(eff.index.toml, TomlIndexMode::Off);
        assert_eq!(eff.daemon.mode, DaemonMode::Off);
        assert_eq!(
            eff.daemon_opt_out_reason,
            Some(DaemonOptOutReason::UserGlobalOff)
        );
        assert_eq!(eff.ignore.excludes, vec!["gen/", "scratch/"]);

        // PANO_TOML overrides local config.
        let eff_env = EffectiveConfig::resolve_with_local(
            &user,
            Some(&project),
            Some(&local),
            &EnvOverrides {
                pano_toml: Some("mise_only".to_string()),
                ..Default::default()
            },
            &CliOverrides::default(),
        )
        .unwrap();
        assert_eq!(eff_env.index.toml, TomlIndexMode::MiseOnly);

        // CLI --toml overrides env, local, project, and user.
        let eff_cli = EffectiveConfig::resolve_with_local(
            &user,
            Some(&project),
            Some(&local),
            &EnvOverrides {
                pano_toml: Some("mise_only".to_string()),
                ..Default::default()
            },
            &CliOverrides {
                toml_mode: Some(TomlIndexMode::All),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(eff_cli.index.toml, TomlIndexMode::All);
    }
}
