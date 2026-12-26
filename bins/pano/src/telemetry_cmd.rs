//! `pano telemetry` — read-only local SSD-safe telemetry summary, status, zero-hit
//! diagnostics, log clearing, and config toggle (`on`/`off`).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use pano_core::{Freshness, FreshnessMode, PanoEnvelope, TelemetryConfig, UserConfig};
use pano_query::{load_effective_config, load_env_overrides};
use pano_storage::{
    USAGE_LOG_FILE, USAGE_PREV_FILE, analyze_telemetry, clear_telemetry_files,
    env_telemetry_enabled_override, is_telemetry_enabled, resolve_telemetry_dir,
    telemetry_disk_bytes,
};
use serde::Serialize;

use crate::cli::{Cli, TelemetryAction, TelemetryArgs, build_cli_overrides, wants_json};
use crate::emit_json;
use crate::setup::{STARTER_CONFIG, detect_hordo_symlink};

#[derive(Debug, Serialize)]
struct TelemetryStatusReport {
    enabled: bool,
    config_enabled: bool,
    env_override: Option<bool>,
    dir: String,
    active_file: String,
    prev_file: String,
    active_bytes: u64,
    prev_bytes: u64,
    total_disk_bytes: u64,
    max_bytes: u64,
    max_total_bytes: u64,
    flush_interval_secs: u64,
    record_queries: bool,
}

#[derive(Debug, Serialize)]
struct TelemetryToggleReport {
    enabled: bool,
    config_path: String,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
}

#[derive(Debug, Serialize)]
struct TelemetryClearReport {
    dir: String,
    files_removed: usize,
}

pub fn run_telemetry(cli: &Cli, args: &TelemetryArgs) -> Result<ExitCode, String> {
    let started = Instant::now();
    let env_ov = load_env_overrides().map_err(|e| e.to_string())?;
    let cli_ov = build_cli_overrides(cli);
    let loaded = load_effective_config(cli.repo.as_deref(), &env_ov, &cli_ov)
        .map_err(|e| e.to_string())?;
    let cfg = loaded.effective.telemetry.clone();
    let dir = resolve_telemetry_dir()
        .ok_or_else(|| "could not resolve telemetry directory (HOME not set)".to_string())?;

    let action = args.action.unwrap_or(TelemetryAction::Summary);
    match action {
        TelemetryAction::Summary => {
            let summary = analyze_telemetry(&dir, cfg.max_bytes, args.limit.max(1));
            if wants_json(cli) {
                return Ok(emit_envelope("telemetry", Some("summary"), &dir, started, &summary));
            }
            outln!("Panograph local usage telemetry ({})", summary.dir);
            outln!(
                "  events: {}  overall: p50={:.2}ms p95={:.2}ms  zero_hits: {}  @seen_saved: {}",
                summary.total_events,
                summary.overall_p50_ms,
                summary.overall_p95_ms,
                summary.zero_hit_events,
                summary.seen_bodies_saved
            );
            outln!(
                "  disk: {} B / {} B max (active={} B, prev={} B)  est_write_rate: {:.2} KiB/day",
                summary.total_disk_bytes,
                summary.max_total_bytes,
                summary.active_bytes,
                summary.prev_bytes,
                summary.est_kib_per_day
            );
            if !summary.by_src.is_empty() {
                let parts: Vec<String> = summary
                    .by_src
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect();
                outln!(
                    "  by_src: {}  hook/mcp_ratio: {:.2}",
                    parts.join(", "),
                    summary.hook_to_mcp_ratio
                );
            }
            if !summary.by_op.is_empty() {
                outln!("  by_op:");
                for (op, st) in &summary.by_op {
                    outln!(
                        "    {:<14} count={:<5} p50={:>6.2}ms p95={:>6.2}ms zero_hits={:<4} bytes={}",
                        op, st.count, st.p50_ms, st.p95_ms, st.zero_hits, st.total_bytes
                    );
                }
            }
            if !summary.top_zero_hits.is_empty() {
                outln!("  top_zero_hits:");
                for zh in &summary.top_zero_hits {
                    let repo = zh.last_repo.as_deref().unwrap_or("-");
                    outln!(
                        "    [{}x] ({}, {}) {}",
                        zh.count, zh.op, repo, zh.query
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        TelemetryAction::Status => {
            let (active_bytes, prev_bytes) = telemetry_disk_bytes(&dir);
            let report = TelemetryStatusReport {
                enabled: is_telemetry_enabled(&cfg),
                config_enabled: cfg.enabled,
                env_override: env_telemetry_enabled_override(),
                dir: dir.display().to_string(),
                active_file: dir.join(USAGE_LOG_FILE).display().to_string(),
                prev_file: dir.join(USAGE_PREV_FILE).display().to_string(),
                active_bytes,
                prev_bytes,
                total_disk_bytes: active_bytes.saturating_add(prev_bytes),
                max_bytes: cfg.max_bytes,
                max_total_bytes: cfg.max_bytes.saturating_mul(2),
                flush_interval_secs: cfg.flush_interval_secs,
                record_queries: cfg.record_queries,
            };
            if wants_json(cli) {
                return Ok(emit_envelope("telemetry", Some("status"), &dir, started, &report));
            }
            outln!(
                "telemetry: {} (config={}, env={:?})",
                if report.enabled { "enabled" } else { "disabled" },
                report.config_enabled,
                report.env_override
            );
            outln!("  dir:            {}", report.dir);
            outln!(
                "  disk:           {} B / {} B max (active={} B, prev={} B)",
                report.total_disk_bytes, report.max_total_bytes, report.active_bytes, report.prev_bytes
            );
            outln!(
                "  flush_interval: {}s  record_queries: {}",
                report.flush_interval_secs, report.record_queries
            );
            Ok(ExitCode::SUCCESS)
        }
        TelemetryAction::ZeroHits => {
            let summary = analyze_telemetry(&dir, cfg.max_bytes, args.limit.max(1));
            if wants_json(cli) {
                return Ok(emit_envelope(
                    "telemetry",
                    Some("zero-hits"),
                    &dir,
                    started,
                    &summary.top_zero_hits,
                ));
            }
            if summary.top_zero_hits.is_empty() {
                outln!("No zero-hit queries recorded.");
            } else {
                for zh in &summary.top_zero_hits {
                    let repo = zh.last_repo.as_deref().unwrap_or("-");
                    outln!("[{}x] ({}, {}) {}", zh.count, zh.op, repo, zh.query);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        TelemetryAction::Clear => {
            let removed = clear_telemetry_files(&dir)
                .map_err(|e| format!("failed to clear telemetry logs in {}: {e}", dir.display()))?;
            let report = TelemetryClearReport {
                dir: dir.display().to_string(),
                files_removed: removed,
            };
            if wants_json(cli) {
                return Ok(emit_envelope("telemetry", Some("clear"), &dir, started, &report));
            }
            outln!("Cleared {removed} telemetry log file(s) in {}", report.dir);
            Ok(ExitCode::SUCCESS)
        }
        TelemetryAction::On => toggle_telemetry(cli, started, true),
        TelemetryAction::Off => toggle_telemetry(cli, started, false),
    }
}

fn toggle_telemetry(cli: &Cli, started: Instant, enable: bool) -> Result<ExitCode, String> {
    let home = env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "HOME is not set".to_string())?;
    let cfg_path = user_config_path(&home);
    if let Some(link_target) = detect_hordo_symlink(&home, &cfg_path) {
        let rep = TelemetryToggleReport {
            enabled: enable,
            config_path: cfg_path.display().to_string(),
            status: "skipped_hordo_symlink".to_string(),
            note: Some(format!(
                "hordo-managed symlink -> {link_target}; edit [telemetry] enabled = {enable} in source"
            )),
        };
        if wants_json(cli) {
            return Ok(emit_envelope(
                "telemetry",
                Some(if enable { "on" } else { "off" }),
                &cfg_path,
                started,
                &rep,
            ));
        }
        outln!(
            "Skipped {}: hordo-managed symlink -> {link_target}",
            rep.config_path
        );
        return Ok(ExitCode::SUCCESS);
    }

    let raw = if cfg_path.exists() {
        fs::read_to_string(&cfg_path)
            .map_err(|e| format!("failed to read {}: {e}", cfg_path.display()))?
    } else {
        STARTER_CONFIG.to_string()
    };

    let mut doc: toml::Value = toml::from_str(&raw)
        .map_err(|e| format!("failed to parse {}: {e}", cfg_path.display()))?;
    let table = doc
        .as_table_mut()
        .ok_or_else(|| format!("{} is not a TOML table", cfg_path.display()))?;
    table
        .entry("schema_version")
        .or_insert_with(|| toml::Value::Integer(1));
    let tel_val = table
        .entry("telemetry")
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    if !tel_val.is_table() {
        *tel_val = toml::Value::Table(toml::map::Map::new());
    }
    let tel_tbl = tel_val.as_table_mut().expect("table");
    tel_tbl.insert("enabled".to_string(), toml::Value::Boolean(enable));

    let rendered = toml::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    UserConfig::from_toml_str(&rendered)
        .map_err(|e| format!("updated config failed validation: {e}"))?;

    if let Some(parent) = cfg_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    fs::write(&cfg_path, rendered)
        .map_err(|e| format!("failed to write {}: {e}", cfg_path.display()))?;

    let rep = TelemetryToggleReport {
        enabled: enable,
        config_path: cfg_path.display().to_string(),
        status: "updated".to_string(),
        note: None,
    };
    if wants_json(cli) {
        return Ok(emit_envelope(
            "telemetry",
            Some(if enable { "on" } else { "off" }),
            &cfg_path,
            started,
            &rep,
        ));
    }
    outln!(
        "Set [telemetry] enabled = {} in {}",
        enable, rep.config_path
    );
    Ok(ExitCode::SUCCESS)
}

fn user_config_path(home: &Path) -> PathBuf {
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("panograph").join("config.toml");
    }
    home.join(".config").join("panograph").join("config.toml")
}

/// Load user telemetry config quickly with zero errors (falling back to defaults on any error).
#[must_use]
pub fn load_telemetry_config_fast() -> TelemetryConfig {
    let Ok(env_ov) = load_env_overrides() else {
        return TelemetryConfig::default();
    };
    if let Some(raw) = &env_ov.pano_telemetry {
        match raw.trim().to_ascii_lowercase().as_str() {
            "0" | "off" | "false" | "no" => {
                return TelemetryConfig {
                    enabled: false,
                    ..TelemetryConfig::default()
                };
            }
            _ => {}
        }
    }
    load_effective_config(None, &env_ov, &pano_core::CliOverrides::default())
        .map(|l| l.effective.telemetry)
        .unwrap_or_default()
}

fn emit_envelope<T: Serialize>(
    command: &str,
    selector: Option<&str>,
    path: &std::path::Path,
    started: Instant,
    data: &T,
) -> ExitCode {
    let freshness = Freshness {
        mode: FreshnessMode::Fresh,
        sync_ms: started.elapsed().as_secs_f64() * 1000.0,
        dirty_files_synced: 0,
        read_only: true,
        legacy_compat: false,
        worktree_overlay: false,
    };
    let env = PanoEnvelope::new(
        command,
        selector.map(ToString::to_string),
        path.display().to_string(),
        0,
        freshness,
        data,
    );
    emit_json(&env)
}
