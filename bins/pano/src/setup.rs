//! `pano setup` (`pano install`) — multi-harness MCP & `<2 ms` hook/adapter installer with
//! hordo symlink protection, `--check` drift detection, `--replace-codegraph`, and
//! non-clobbering `~/.config/panograph/{ignore,config.toml}` scaffolding.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use pano_core::{Freshness, FreshnessMode, PanoEnvelope, UserConfig};
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::cli::{Cli, CliMcpTransport, HarnessTarget, SetupArgs, wants_json};
use crate::emit_json;

pub(crate) const STARTER_IGNORE: &str = "\
# Panograph user-global ignore file (~/.config/panograph/ignore)
# Layer 3 of the 5-layer BurntSushi ignore stack. Supports `!` negation across repos.
# Safety defaults (.git/, .panograph/, .codegraph/, node_modules/, target/, dist/) are always active.

*.min.js
*.min.css
*.map
coverage/
.DS_Store
";

pub(crate) const STARTER_CONFIG: &str = "\
schema_version = 1

[daemon]
mode = \"off\"
idle_ttl_secs = 900
max_repos = 8

[ignore]
respect_gitignore = true
global_file = \"~/.config/panograph/ignore\"
project_file = \".panographignore\"

[mcp]
transport = \"stdio\"
sse_listen = \"127.0.0.1:7521\"

[remote]
mode = \"hybrid\"

[telemetry]
enabled = true
max_bytes = 2097152
flush_interval_secs = 60
record_queries = true
";

const MCP_JSON_TEMPLATE: &str = include_str!("../../../.mcp.json");
const GEMINI_EXTENSION_JSON: &str = include_str!("../../../gemini-extension.json");
const CURSOR_PLUGIN_JSON: &str = include_str!("../../../.cursor-plugin/plugin.json");
const RULE_PANOGRAPH_MD: &str = include_str!("../../../rules/panograph.md");
const RULE_PANOGRAPH_MDC: &str = include_str!("../../../rules/panograph.mdc");
const SKILL_PANOGRAPH_MD: &str = include_str!("../../../skills/panograph/SKILL.md");
const HOOKS_JSON_TEMPLATE: &str = include_str!("../../../hooks/hooks.json");

const AGY_PLUGIN_JSON: &str = include_str!("../../../plugins/agy-panograph/plugin.json");
const AGY_HOOKS_JSON_TEMPLATE: &str = include_str!("../../../plugins/agy-panograph/hooks.json");
const AGY_RULES_AGENTS_MD: &str = include_str!("../../../plugins/agy-panograph/rules/AGENTS.md");
const CODEX_HOOKS_JSON_TEMPLATE: &str = include_str!("../../../plugins/codex-panograph/hooks.json");

const OMP_EXTENSION_TS: &str = include_str!("../../../plugins/omp-panograph/panograph.ts");
const OPENCODE_PLUGIN_TS: &str = include_str!("../../../plugins/opencode-panograph/panograph.ts");
const PI_EXTENSION_TS: &str = include_str!("../../../plugins/pi-panograph/panograph.ts");

fn rewrite_pano_bin_in_json_value(val: &mut Value, pano_bin: &str) {
    match val {
        Value::Object(map) => {
            if let Some(Value::String(cmd)) = map.get_mut("command") {
                if cmd == "pano" {
                    *cmd = pano_bin.to_string();
                } else if let Some(rest) = cmd.strip_prefix("pano ") {
                    *cmd = format!("{pano_bin} {rest}");
                }
            }
            for v in map.values_mut() {
                rewrite_pano_bin_in_json_value(v, pano_bin);
            }
        }
        Value::Array(items) => {
            for item in items {
                rewrite_pano_bin_in_json_value(item, pano_bin);
            }
        }
        _ => {}
    }
}

fn render_json_template(template: &str, pano_bin: &str) -> String {
    if pano_bin == "pano" {
        return template.to_string();
    }
    let Ok(mut val) = serde_json::from_str::<Value>(template) else {
        return template.to_string();
    };
    rewrite_pano_bin_in_json_value(&mut val, pano_bin);
    format!(
        "{}\n",
        serde_json::to_string_pretty(&val).unwrap_or_else(|_| template.to_string())
    )
}

fn render_gemini_extension_json(pano_bin: &str, enable_mcp: bool) -> String {
    let Ok(mut val) = serde_json::from_str::<Value>(GEMINI_EXTENSION_JSON) else {
        return GEMINI_EXTENSION_JSON.to_string();
    };
    if enable_mcp {
        if pano_bin != "pano" {
            rewrite_pano_bin_in_json_value(&mut val, pano_bin);
        }
    } else if let Some(obj) = val.as_object_mut() {
        obj.remove("mcpServers");
    }
    format!(
        "{}\n",
        serde_json::to_string_pretty(&val).unwrap_or_else(|_| GEMINI_EXTENSION_JSON.to_string())
    )
}

#[derive(Debug, Clone, Serialize)]
pub struct SetupAction {
    pub harness: String,
    pub component: String,
    pub path: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SetupReport {
    pub home: String,
    pub dry_run: bool,
    pub check_mode: bool,
    pub drift_detected: bool,
    pub mcp_enabled: bool,
    pub mcp_transport: String,
    pub hooks_enabled: bool,
    pub replace_codegraph: bool,
    pub pano_command: String,
    pub actions: Vec<SetupAction>,
    pub elapsed_ms: u64,
}

pub fn run_setup(cli: &Cli, args: &SetupArgs) -> Result<ExitCode, String> {
    let started = Instant::now();
    let home = resolve_home_dir(args)?;
    let effective_dry_run = args.dry_run || args.check;
    let sse_url = args
        .sse_url
        .clone()
        .unwrap_or_else(|| "http://127.0.0.1:7521/mcp".to_string());
    let pano_bin = resolve_pano_command(&home);

    let mut actions = Vec::new();

    // 1. Non-clobbering `~/.config/panograph/ignore` and `config.toml` (`schema_version = 1`).
    let pano_cfg_dir = home.join(".config").join("panograph");
    actions.push(scaffold_if_absent(
        &home,
        "panograph",
        "global_ignore",
        &pano_cfg_dir.join("ignore"),
        STARTER_IGNORE,
        effective_dry_run,
    )?);

    UserConfig::from_toml_str(STARTER_CONFIG)
        .map_err(|e| format!("internal starter config invalid: {e}"))?;
    actions.push(scaffold_if_absent(
        &home,
        "panograph",
        "user_config",
        &pano_cfg_dir.join("config.toml"),
        STARTER_CONFIG,
        effective_dry_run,
    )?);

    // 2. Selected agent harnesses (preserving order, deduplicated).
    let targets = expand_targets(&args.harness);

    for target in targets {
        configure_harness(
            &home,
            target,
            &pano_bin,
            !args.no_mcp,
            args.mcp_transport,
            &sse_url,
            !args.no_hooks,
            args.replace_codegraph,
            args.force,
            effective_dry_run,
            &mut actions,
        )?;
    }

    let drift_detected = actions.iter().any(|a| {
        matches!(
            a.status.as_str(),
            "would_create" | "would_update" | "would_remove"
        )
    });

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let report = SetupReport {
        home: home.display().to_string(),
        dry_run: effective_dry_run,
        check_mode: args.check,
        drift_detected,
        mcp_enabled: !args.no_mcp,
        mcp_transport: match args.mcp_transport {
            CliMcpTransport::Stdio => "stdio".to_string(),
            CliMcpTransport::Sse => "sse".to_string(),
        },
        hooks_enabled: !args.no_hooks,
        replace_codegraph: args.replace_codegraph,
        pano_command: pano_bin,
        actions,
        elapsed_ms,
    };

    let exit_code = if args.check && drift_detected {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    };

    if wants_json(cli) {
        let freshness = Freshness {
            mode: FreshnessMode::Fresh,
            sync_ms: elapsed_ms as f64,
            dirty_files_synced: 0,
            read_only: effective_dry_run,
            legacy_compat: false,
            worktree_overlay: false,
        };
        let env = PanoEnvelope::new(
            "setup",
            Some(
                args.harness
                    .iter()
                    .map(|h| format!("{h:?}").to_ascii_lowercase())
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            report.home.clone(),
            0,
            freshness,
            report,
        );
        let _ = emit_json(&env);
        return Ok(exit_code);
    }

    let mode_tag = if args.check {
        "[check] "
    } else if args.dry_run {
        "[dry-run] "
    } else {
        ""
    };
    outln!("Panograph setup {}(home: {})", mode_tag, report.home);
    outln!(
        "  binary: {}  mcp: {} ({})  hooks: {}",
        report.pano_command,
        if report.mcp_enabled { "enabled" } else { "disabled (--no-mcp)" },
        report.mcp_transport,
        if report.hooks_enabled { "enabled" } else { "disabled (--no-hooks)" }
    );
    for a in &report.actions {
        outln!(
            "  [{:<21}] {:<8} {:<15} {}",
            a.status, a.harness, a.component, a.path
        );
        if let Some(note) = &a.note {
            outln!("      note: {note}");
        }
    }
    if args.check && drift_detected {
        outln!("Drift detected — run `pano setup --yes` to apply.");
    }
    Ok(exit_code)
}

fn expand_targets(raw: &[HarnessTarget]) -> Vec<HarnessTarget> {
    if raw.is_empty() || raw.contains(&HarnessTarget::All) {
        return vec![
            HarnessTarget::Claude,
            HarnessTarget::Agy,
            HarnessTarget::Codex,
            HarnessTarget::Omp,
            HarnessTarget::Opencode,
            HarnessTarget::Pi,
            HarnessTarget::Cursor,
            HarnessTarget::Gemini,
        ];
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for &t in raw {
        let key = format!("{t:?}");
        if seen.insert(key) {
            out.push(t);
        }
    }
    out
}

/// Prefer `<home>/.local/share/mise/shims/pano` when executable; otherwise fall back to `"pano"`.
fn resolve_pano_command(home: &Path) -> String {
    let mise_shim = home
        .join(".local")
        .join("share")
        .join("mise")
        .join("shims")
        .join("pano");
    if is_executable_file(&mise_shim) {
        return mise_shim.display().to_string();
    }
    "pano".to_string()
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn resolve_home_dir(args: &SetupArgs) -> Result<PathBuf, String> {
    if let Some(home) = &args.home {
        return Ok(home.clone());
    }
    env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "HOME is not set; pass `--home <DIR>`".to_string())
}

/// Detect whether `target` (or any parent component below `home`) is a symlink pointing
/// into `~/.hordo/` or `.dotfiles/home/.hordo/`. Never clobber live hordo-managed symlinks!
pub(crate) fn detect_hordo_symlink(home: &Path, target: &Path) -> Option<String> {
    let mut check_paths = Vec::new();
    let mut cur = target.to_path_buf();
    loop {
        check_paths.push(cur.clone());
        if cur == home {
            break;
        }
        if !cur.pop() {
            break;
        }
    }

    for p in check_paths {
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.file_type().is_symlink() {
                let raw_link = fs::read_link(&p).ok();
                let resolved = fs::canonicalize(&p).ok();
                let raw_s = raw_link
                    .as_ref()
                    .map(|l| l.to_string_lossy().to_string())
                    .unwrap_or_default();
                let res_s = resolved
                    .as_ref()
                    .map(|l| l.to_string_lossy().to_string())
                    .unwrap_or_default();
                if raw_s.contains(".hordo") || res_s.contains(".hordo") {
                    return Some(if raw_s.is_empty() { res_s } else { raw_s });
                }
            }
        }
    }
    None
}

fn is_dangling_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink() && !path.exists())
        .unwrap_or(false)
}

fn scaffold_if_absent(
    home: &Path,
    harness: &str,
    component: &str,
    path: &Path,
    content: &str,
    dry_run: bool,
) -> Result<SetupAction, String> {
    if let Some(link_target) = detect_hordo_symlink(home, path) {
        return Ok(SetupAction {
            harness: harness.to_string(),
            component: component.to_string(),
            path: path.display().to_string(),
            status: "skipped_hordo_symlink".to_string(),
            note: Some(format!(
                "hordo-managed symlink -> {link_target}; preserved without modification"
            )),
        });
    }

    if path.exists() {
        return Ok(SetupAction {
            harness: harness.to_string(),
            component: component.to_string(),
            path: path.display().to_string(),
            status: "kept_existing".to_string(),
            note: Some("existing user file preserved (non-clobbering)".to_string()),
        });
    }

    if !dry_run {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        fs::write(path, content)
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    }

    Ok(SetupAction {
        harness: harness.to_string(),
        component: component.to_string(),
        path: path.display().to_string(),
        status: if dry_run {
            "would_create".to_string()
        } else {
            "created".to_string()
        },
        note: None,
    })
}

fn sync_adapter_file(
    home: &Path,
    harness: &str,
    component: &str,
    path: &Path,
    content: &str,
    force: bool,
    dry_run: bool,
) -> Result<SetupAction, String> {
    let dangling = is_dangling_symlink(path);
    if !dangling
        && let Some(link_target) = detect_hordo_symlink(home, path)
    {
        return Ok(SetupAction {
            harness: harness.to_string(),
            component: component.to_string(),
            path: path.display().to_string(),
            status: "skipped_hordo_symlink".to_string(),
            note: Some(format!(
                "hordo-managed symlink -> {link_target}; preserved without modification"
            )),
        });
    }

    let existed = path.exists();
    if existed
        && !dangling
        && let Ok(cur) = fs::read_to_string(path)
        && cur == content
    {
        return Ok(SetupAction {
            harness: harness.to_string(),
            component: component.to_string(),
            path: path.display().to_string(),
            status: "unchanged".to_string(),
            note: None,
        });
    }

    if dangling && !force && !dry_run {
        return Ok(SetupAction {
            harness: harness.to_string(),
            component: component.to_string(),
            path: path.display().to_string(),
            status: "skipped_dangling_symlink".to_string(),
            note: Some("dangling symlink; pass --force to replace".to_string()),
        });
    }

    if !dry_run {
        if dangling {
            let _ = fs::remove_file(path);
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        fs::write(path, content)
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    }

    let status = match (dry_run, existed) {
        (true, false) => "would_create",
        (true, true) => "would_update",
        (false, false) => "created",
        (false, true) => "updated",
    };
    Ok(SetupAction {
        harness: harness.to_string(),
        component: component.to_string(),
        path: path.display().to_string(),
        status: status.to_string(),
        note: None,
    })
}

fn remove_legacy_file_if_unmanaged(
    home: &Path,
    harness: &str,
    component: &str,
    path: &Path,
    dry_run: bool,
) -> Result<Option<SetupAction>, String> {
    if fs::symlink_metadata(path).is_err() {
        return Ok(None);
    }
    if !is_dangling_symlink(path)
        && let Some(link_target) = detect_hordo_symlink(home, path)
    {
        return Ok(Some(SetupAction {
            harness: harness.to_string(),
            component: component.to_string(),
            path: path.display().to_string(),
            status: "skipped_hordo_symlink".to_string(),
            note: Some(format!("legacy file is hordo-managed -> {link_target}")),
        }));
    }
    if !dry_run {
        fs::remove_file(path)
            .map_err(|e| format!("failed to remove legacy {}: {e}", path.display()))?;
    }
    Ok(Some(SetupAction {
        harness: harness.to_string(),
        component: component.to_string(),
        path: path.display().to_string(),
        status: if dry_run {
            "would_remove".to_string()
        } else {
            "removed".to_string()
        },
        note: Some("retired legacy codegraph adapter (--replace-codegraph)".to_string()),
    }))
}

fn prune_json_key_if_unmanaged(
    home: &Path,
    harness: &str,
    component: &str,
    path: &Path,
    key: &str,
    dry_run: bool,
) -> Result<Option<SetupAction>, String> {
    if !path.exists() {
        return Ok(None);
    }
    if let Some(link_target) = detect_hordo_symlink(home, path) {
        return Ok(Some(SetupAction {
            harness: harness.to_string(),
            component: component.to_string(),
            path: path.display().to_string(),
            status: "skipped_hordo_symlink".to_string(),
            note: Some(format!("hordo-managed symlink -> {link_target}")),
        }));
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let Ok(mut doc) = serde_json::from_str::<Value>(&raw) else {
        return Ok(None);
    };
    let Some(obj) = doc.as_object_mut() else {
        return Ok(None);
    };
    if obj.remove(key).is_none() {
        return Ok(None);
    }
    if !dry_run {
        let mut rendered = serde_json::to_string_pretty(&doc)
            .map_err(|e| format!("failed to serialize {}: {e}", path.display()))?;
        rendered.push('\n');
        fs::write(path, rendered)
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    }
    Ok(Some(SetupAction {
        harness: harness.to_string(),
        component: component.to_string(),
        path: path.display().to_string(),
        status: if dry_run {
            "would_update".to_string()
        } else {
            "updated".to_string()
        },
        note: Some(format!("removed legacy {key} hook entry (--replace-codegraph)")),
    }))
}

#[allow(clippy::too_many_arguments)]
fn configure_harness(
    home: &Path,
    target: HarnessTarget,
    pano_bin: &str,
    enable_mcp: bool,
    transport: CliMcpTransport,
    sse_url: &str,
    enable_hooks: bool,
    replace_codegraph: bool,
    force: bool,
    dry_run: bool,
    actions: &mut Vec<SetupAction>,
) -> Result<(), String> {
    let stdio_entry = json!({
        "command": pano_bin,
        "args": ["mcp"]
    });
    let omp_stdio_entry = json!({
        "type": "stdio",
        "command": pano_bin,
        "args": ["mcp"]
    });
    let sse_entry = json!({
        "type": "sse",
        "url": sse_url
    });

    match target {
        HarnessTarget::Claude => {
            if enable_mcp {
                let entry = match transport {
                    CliMcpTransport::Stdio => stdio_entry,
                    CliMcpTransport::Sse => sse_entry,
                };
                actions.push(upsert_json_mcp(
                    home,
                    "claude",
                    &home.join(".claude.json"),
                    &["mcpServers", "panograph"],
                    entry,
                    replace_codegraph.then_some(&["mcpServers", "codegraph"][..]),
                    dry_run,
                )?);
            }
            if enable_hooks {
                actions.push(upsert_claude_hooks(
                    home,
                    "claude",
                    &home.join(".claude").join("settings.json"),
                    pano_bin,
                    dry_run,
                )?);
            }
        }
        HarnessTarget::Agy => {
            let agy_dir = home.join(".gemini").join("config");
            if enable_mcp {
                let entry = match transport {
                    CliMcpTransport::Stdio => stdio_entry,
                    CliMcpTransport::Sse => sse_entry,
                };
                actions.push(upsert_json_mcp(
                    home,
                    "agy",
                    &agy_dir.join("mcp_config.json"),
                    &["mcpServers", "panograph"],
                    entry,
                    replace_codegraph.then_some(&["mcpServers", "codegraph"][..]),
                    dry_run,
                )?);
            }
            if enable_hooks {
                let hordo_hooks = agy_dir
                    .join("plugins")
                    .join("hordo")
                    .join("claude-hooks.json");
                let hordo_already_wires = fs::read_to_string(&hordo_hooks)
                    .map(|s| s.contains("pano hook"))
                    .unwrap_or(false);
                let plugin_dir = agy_dir.join("plugins").join("panograph");
                if hordo_already_wires {
                    actions.push(SetupAction {
                        harness: "agy".to_string(),
                        component: "hook".to_string(),
                        path: plugin_dir.display().to_string(),
                        status: "skipped_hordo_plugin".to_string(),
                        note: Some(
                            "hordo plugins/hordo/claude-hooks.json already wires `pano hook`; skipped duplicate plugin"
                                .to_string(),
                        ),
                    });
                } else {
                    actions.push(sync_adapter_file(
                        home,
                        "agy",
                        "plugin_manifest",
                        &plugin_dir.join("plugin.json"),
                        AGY_PLUGIN_JSON,
                        force,
                        dry_run,
                    )?);
                    actions.push(sync_adapter_file(
                        home,
                        "agy",
                        "hook",
                        &plugin_dir.join("hooks.json"),
                        &render_json_template(AGY_HOOKS_JSON_TEMPLATE, pano_bin),
                        force,
                        dry_run,
                    )?);
                    actions.push(sync_adapter_file(
                        home,
                        "agy",
                        "rule",
                        &plugin_dir.join("rules").join("AGENTS.md"),
                        AGY_RULES_AGENTS_MD,
                        force,
                        dry_run,
                    )?);
                    actions.push(sync_adapter_file(
                        home,
                        "agy",
                        "skill",
                        &plugin_dir.join("skills").join("panograph").join("SKILL.md"),
                        SKILL_PANOGRAPH_MD,
                        force,
                        dry_run,
                    )?);
                }
            }
            if replace_codegraph {
                if let Some(act) = remove_legacy_file_if_unmanaged(
                    home,
                    "agy",
                    "legacy_hook",
                    &agy_dir.join("hooks").join("agy-codegraph-remind.sh"),
                    dry_run,
                )? {
                    actions.push(act);
                }
                if let Some(act) = prune_json_key_if_unmanaged(
                    home,
                    "agy",
                    "legacy_hook",
                    &agy_dir.join("hooks.json"),
                    "codegraph-remind",
                    dry_run,
                )? {
                    actions.push(act);
                }
            }
        }
        HarnessTarget::Codex => {
            if enable_mcp {
                actions.push(upsert_codex_toml_mcp(
                    home,
                    &home.join(".codex").join("config.toml"),
                    pano_bin,
                    transport,
                    sse_url,
                    replace_codegraph,
                    dry_run,
                )?);
            }
            if enable_hooks {
                actions.push(upsert_claude_hooks(
                    home,
                    "codex",
                    &home.join(".codex").join("hooks.json"),
                    pano_bin,
                    dry_run,
                )?);
            }
        }
        HarnessTarget::Omp => {
            let omp_dir = home.join(".omp").join("agent");
            if enable_mcp {
                let entry = match transport {
                    CliMcpTransport::Stdio => omp_stdio_entry,
                    CliMcpTransport::Sse => sse_entry,
                };
                actions.push(upsert_json_mcp(
                    home,
                    "omp",
                    &omp_dir.join("mcp.json"),
                    &["mcpServers", "panograph"],
                    entry,
                    replace_codegraph.then_some(&["mcpServers", "codegraph"][..]),
                    dry_run,
                )?);
            }
            if enable_hooks {
                actions.push(sync_adapter_file(
                    home,
                    "omp",
                    "hook_adapter",
                    &omp_dir.join("extensions").join("panograph.ts"),
                    OMP_EXTENSION_TS,
                    force,
                    dry_run,
                )?);
            }
            if replace_codegraph {
                if let Some(act) = remove_legacy_file_if_unmanaged(
                    home,
                    "omp",
                    "legacy_hook",
                    &omp_dir.join("extensions").join("codegraph-remind.ts"),
                    dry_run,
                )? {
                    actions.push(act);
                }
            }
        }
        HarnessTarget::Opencode => {
            let oc_dir = home.join(".config").join("opencode");
            if enable_mcp {
                let jsonc = oc_dir.join("opencode.jsonc");
                let json_plain = oc_dir.join("opencode.json");
                let mcp_path = if jsonc.exists() || !json_plain.exists() {
                    jsonc
                } else {
                    json_plain
                };
                let oc_entry = match transport {
                    CliMcpTransport::Stdio => json!({
                        "type": "local",
                        "command": [pano_bin, "mcp"],
                        "disabled": false,
                        "codemode": false
                    }),
                    CliMcpTransport::Sse => json!({
                        "type": "remote",
                        "url": sse_url,
                        "disabled": false,
                        "codemode": false
                    }),
                };
                actions.push(upsert_json_mcp(
                    home,
                    "opencode",
                    &mcp_path,
                    &["mcp", "servers", "panograph"],
                    oc_entry,
                    replace_codegraph.then_some(&["mcp", "servers", "codegraph"][..]),
                    dry_run,
                )?);
            }
            if enable_hooks {
                actions.push(sync_adapter_file(
                    home,
                    "opencode",
                    "hook_adapter",
                    &oc_dir.join("plugins").join("panograph.ts"),
                    OPENCODE_PLUGIN_TS,
                    force,
                    dry_run,
                )?);
            }
        }
        HarnessTarget::Pi => {
            let pi_dir = home.join(".pi").join("agent");
            if enable_mcp {
                let entry = match transport {
                    CliMcpTransport::Stdio => stdio_entry,
                    CliMcpTransport::Sse => sse_entry,
                };
                actions.push(upsert_json_mcp(
                    home,
                    "pi",
                    &pi_dir.join("mcp.json"),
                    &["mcpServers", "panograph"],
                    entry,
                    replace_codegraph.then_some(&["mcpServers", "codegraph"][..]),
                    dry_run,
                )?);
            }
            if enable_hooks {
                actions.push(sync_adapter_file(
                    home,
                    "pi",
                    "hook_adapter",
                    &pi_dir.join("extensions").join("panograph.ts"),
                    PI_EXTENSION_TS,
                    force,
                    dry_run,
                )?);
            }
            if replace_codegraph {
                if let Some(act) = remove_legacy_file_if_unmanaged(
                    home,
                    "pi",
                    "legacy_hook",
                    &pi_dir.join("extensions").join("codegraph-remind.ts"),
                    dry_run,
                )? {
                    actions.push(act);
                }
            }
        }
        HarnessTarget::Cursor => {
            let cursor_dir = home.join(".cursor");
            if enable_mcp {
                let entry = match transport {
                    CliMcpTransport::Stdio => stdio_entry,
                    CliMcpTransport::Sse => sse_entry,
                };
                actions.push(upsert_json_mcp(
                    home,
                    "cursor",
                    &cursor_dir.join("mcp.json"),
                    &["mcpServers", "panograph"],
                    entry,
                    replace_codegraph.then_some(&["mcpServers", "codegraph"][..]),
                    dry_run,
                )?);
            }
            let plugin_dir = cursor_dir.join("plugins").join("local").join("panograph");
            actions.push(sync_adapter_file(
                home,
                "cursor",
                "plugin_manifest",
                &plugin_dir.join(".cursor-plugin").join("plugin.json"),
                CURSOR_PLUGIN_JSON,
                force,
                dry_run,
            )?);
            actions.push(sync_adapter_file(
                home,
                "cursor",
                "plugin_mcp",
                &plugin_dir.join(".mcp.json"),
                &render_json_template(MCP_JSON_TEMPLATE, pano_bin),
                force,
                dry_run,
            )?);
            actions.push(sync_adapter_file(
                home,
                "cursor",
                "rule",
                &plugin_dir.join("rules").join("panograph.mdc"),
                RULE_PANOGRAPH_MDC,
                force,
                dry_run,
            )?);
            actions.push(sync_adapter_file(
                home,
                "cursor",
                "skill",
                &plugin_dir.join("skills").join("panograph").join("SKILL.md"),
                SKILL_PANOGRAPH_MD,
                force,
                dry_run,
            )?);
            if enable_hooks {
                actions.push(sync_adapter_file(
                    home,
                    "cursor",
                    "hook",
                    &plugin_dir.join("hooks").join("hooks.json"),
                    &render_json_template(HOOKS_JSON_TEMPLATE, pano_bin),
                    force,
                    dry_run,
                )?);
            }
        }
        HarnessTarget::Gemini => {
            let ext_dir = home.join(".gemini").join("extensions").join("panograph");
            actions.push(sync_adapter_file(
                home,
                "gemini",
                "extension_manifest",
                &ext_dir.join("gemini-extension.json"),
                &render_gemini_extension_json(pano_bin, enable_mcp),
                force,
                dry_run,
            )?);
            actions.push(sync_adapter_file(
                home,
                "gemini",
                "rule",
                &ext_dir.join("rules").join("panograph.md"),
                RULE_PANOGRAPH_MD,
                force,
                dry_run,
            )?);
            actions.push(sync_adapter_file(
                home,
                "gemini",
                "skill",
                &ext_dir.join("skills").join("panograph").join("SKILL.md"),
                SKILL_PANOGRAPH_MD,
                force,
                dry_run,
            )?);
            if enable_hooks {
                actions.push(sync_adapter_file(
                    home,
                    "gemini",
                    "hook",
                    &ext_dir.join("hooks").join("hooks.json"),
                    &render_json_template(HOOKS_JSON_TEMPLATE, pano_bin),
                    force,
                    dry_run,
                )?);
            }
        }
        HarnessTarget::All => {}
    }

    Ok(())
}

fn upsert_json_mcp(
    home: &Path,
    harness: &str,
    path: &Path,
    key_path: &[&str],
    entry: Value,
    remove_key_path: Option<&[&str]>,
    dry_run: bool,
) -> Result<SetupAction, String> {
    if let Some(link_target) = detect_hordo_symlink(home, path) {
        return Ok(SetupAction {
            harness: harness.to_string(),
            component: "mcp".to_string(),
            path: path.display().to_string(),
            status: "skipped_hordo_symlink".to_string(),
            note: Some(format!(
                "hordo-managed symlink -> {link_target}; edit in ~/.dotfiles/home/.hordo/ and sync with hordo"
            )),
        });
    }

    let existed = path.exists();
    let mut root: Value = if existed {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        parse_lenient_json(&raw).unwrap_or_else(|| Value::Object(Map::new()))
    } else {
        Value::Object(Map::new())
    };

    let before = root.clone();
    set_nested_json(&mut root, key_path, entry);
    let mut removed_legacy = false;
    if let Some(rem_path) = remove_key_path {
        removed_legacy = remove_nested_json(&mut root, rem_path);
    }

    if existed && root == before {
        return Ok(SetupAction {
            harness: harness.to_string(),
            component: "mcp".to_string(),
            path: path.display().to_string(),
            status: "unchanged".to_string(),
            note: None,
        });
    }

    let formatted = format!(
        "{}\n",
        serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?
    );
    if !dry_run {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        fs::write(path, formatted)
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    }

    let status = match (dry_run, existed) {
        (true, false) => "would_create",
        (true, true) => "would_update",
        (false, false) => "created",
        (false, true) => "updated",
    };
    Ok(SetupAction {
        harness: harness.to_string(),
        component: "mcp".to_string(),
        path: path.display().to_string(),
        status: status.to_string(),
        note: removed_legacy.then(|| "removed legacy codegraph MCP entry".to_string()),
    })
}

fn upsert_claude_hooks(
    home: &Path,
    harness: &str,
    path: &Path,
    pano_bin: &str,
    dry_run: bool,
) -> Result<SetupAction, String> {
    if let Some(link_target) = detect_hordo_symlink(home, path) {
        return Ok(SetupAction {
            harness: harness.to_string(),
            component: "hook".to_string(),
            path: path.display().to_string(),
            status: "skipped_hordo_symlink".to_string(),
            note: Some(format!(
                "hordo-managed symlink -> {link_target}; link `hooks/panograph` via hordo"
            )),
        });
    }

    let existed = path.exists();
    let mut root: Value = if existed {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        parse_lenient_json(&raw).unwrap_or_else(|| Value::Object(Map::new()))
    } else {
        Value::Object(Map::new())
    };
    if !root.is_object() {
        root = Value::Object(Map::new());
    }
    let before = root.clone();

    let hooks_obj = root
        .as_object_mut()
        .expect("object")
        .entry("hooks")
        .or_insert_with(|| Value::Object(Map::new()));
    if !hooks_obj.is_object() {
        *hooks_obj = Value::Object(Map::new());
    }

    let template = if harness == "codex" {
        CODEX_HOOKS_JSON_TEMPLATE
    } else {
        HOOKS_JSON_TEMPLATE
    };
    let rendered_tpl = render_json_template(template, pano_bin);
    if let Ok(Value::Object(tpl_root)) = serde_json::from_str::<Value>(&rendered_tpl)
        && let Some(Value::Object(tpl_hooks)) = tpl_root.get("hooks")
    {
        for (event_name, tpl_entries) in tpl_hooks {
            let Some(Value::Array(entries)) = Some(tpl_entries) else {
                continue;
            };
            let event_arr = hooks_obj
                .as_object_mut()
                .expect("object")
                .entry(event_name.clone())
                .or_insert_with(|| Value::Array(Vec::new()));
            if !event_arr.is_array() {
                *event_arr = Value::Array(Vec::new());
            }
            let already = event_arr
                .as_array()
                .is_some_and(|arr| arr.iter().any(|entry| entry.to_string().contains("pano hook")));
            if !already {
                for entry in entries {
                    event_arr.as_array_mut().expect("array").push(entry.clone());
                }
            }
        }
    }

    if existed && root == before {
        return Ok(SetupAction {
            harness: harness.to_string(),
            component: "hook".to_string(),
            path: path.display().to_string(),
            status: "unchanged".to_string(),
            note: None,
        });
    }

    let formatted = format!(
        "{}\n",
        serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?
    );
    if !dry_run {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        fs::write(path, formatted)
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    }

    let status = match (dry_run, existed) {
        (true, false) => "would_create",
        (true, true) => "would_update",
        (false, false) => "created",
        (false, true) => "updated",
    };
    Ok(SetupAction {
        harness: harness.to_string(),
        component: "hook".to_string(),
        path: path.display().to_string(),
        status: status.to_string(),
        note: None,
    })
}

fn upsert_codex_toml_mcp(
    home: &Path,
    path: &Path,
    pano_bin: &str,
    transport: CliMcpTransport,
    sse_url: &str,
    replace_codegraph: bool,
    dry_run: bool,
) -> Result<SetupAction, String> {
    if let Some(link_target) = detect_hordo_symlink(home, path) {
        return Ok(SetupAction {
            harness: "codex".to_string(),
            component: "mcp".to_string(),
            path: path.display().to_string(),
            status: "skipped_hordo_symlink".to_string(),
            note: Some(format!(
                "hordo-managed symlink -> {link_target}; edit in ~/.dotfiles/home/.hordo/"
            )),
        });
    }

    let block = match transport {
        CliMcpTransport::Stdio => {
            format!("[mcp_servers.panograph]\ncommand = \"{pano_bin}\"\nargs = [\"mcp\"]\n")
        }
        CliMcpTransport::Sse => {
            format!("[mcp_servers.panograph]\nurl = \"{sse_url}\"\n")
        }
    };

    let existed = path.exists();
    let existing = if existed {
        fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?
    } else {
        String::new()
    };

    let mut next = if replace_codegraph {
        strip_toml_section(&existing, "[mcp_servers.codegraph]")
    } else {
        existing.clone()
    };

    if !next.contains("[mcp_servers.panograph]") {
        if !next.is_empty() && !next.ends_with('\n') {
            next.push('\n');
        }
        if !next.is_empty() {
            next.push('\n');
        }
        next.push_str(&block);
    }

    if existed && next == existing {
        return Ok(SetupAction {
            harness: "codex".to_string(),
            component: "mcp".to_string(),
            path: path.display().to_string(),
            status: "unchanged".to_string(),
            note: Some("existing [mcp_servers.panograph] preserved".to_string()),
        });
    }

    if !dry_run {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        fs::write(path, next).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    }

    let status = match (dry_run, existed) {
        (true, false) => "would_create",
        (true, true) => "would_update",
        (false, false) => "created",
        (false, true) => "updated",
    };
    Ok(SetupAction {
        harness: "codex".to_string(),
        component: "mcp".to_string(),
        path: path.display().to_string(),
        status: status.to_string(),
        note: None,
    })
}

fn strip_toml_section(src: &str, header: &str) -> String {
    let mut out = Vec::new();
    let mut skipping = false;
    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed == header {
            skipping = true;
            continue;
        }
        if skipping && trimmed.starts_with('[') && trimmed.ends_with(']') {
            skipping = false;
        }
        if !skipping {
            out.push(line);
        }
    }
    let mut joined = out.join("\n");
    if src.ends_with('\n') && !joined.is_empty() {
        joined.push('\n');
    }
    joined
}

fn parse_lenient_json(raw: &str) -> Option<Value> {
    if let Ok(v) = serde_json::from_str::<Value>(raw) {
        return Some(v);
    }
    let stripped: String = raw
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    serde_json::from_str::<Value>(&stripped).ok()
}

fn set_nested_json(root: &mut Value, path: &[&str], value: Value) {
    if path.is_empty() {
        return;
    }
    if !root.is_object() {
        *root = Value::Object(Map::new());
    }
    let mut cur = root;
    for key in &path[..path.len() - 1] {
        let obj = cur.as_object_mut().expect("object");
        let next = obj
            .entry((*key).to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if !next.is_object() {
            *next = Value::Object(Map::new());
        }
        cur = next;
    }
    let last = path[path.len() - 1];
    cur.as_object_mut()
        .expect("object")
        .insert(last.to_string(), value);
}

fn remove_nested_json(root: &mut Value, path: &[&str]) -> bool {
    if path.is_empty() {
        return false;
    }
    let mut cur = root;
    for key in &path[..path.len() - 1] {
        let Some(next) = cur.as_object_mut().and_then(|o| o.get_mut(*key)) else {
            return false;
        };
        cur = next;
    }
    let last = path[path.len() - 1];
    cur.as_object_mut()
        .and_then(|o| o.remove(last))
        .is_some()
}
