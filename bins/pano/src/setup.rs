//! `pano setup` — multi-harness MCP & `<5 ms` prompt-hook installer with hordo symlink
//! protection and non-clobbering `~/.config/panograph/{ignore,config.toml}` scaffolding.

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

const STARTER_IGNORE: &str = "\
# Panograph user-global ignore file (~/.config/panograph/ignore)
# Layer 3 of the 5-layer BurntSushi ignore stack. Supports `!` negation across repos.
# Safety defaults (.git/, .panograph/, .codegraph/, node_modules/, target/, dist/) are always active.

*.min.js
*.min.css
*.map
coverage/
.DS_Store
";

const STARTER_CONFIG: &str = "\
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
";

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
    pub mcp_transport: String,
    pub hooks_enabled: bool,
    pub actions: Vec<SetupAction>,
    pub elapsed_ms: u64,
}

pub fn run_setup(cli: &Cli, args: &SetupArgs) -> Result<ExitCode, String> {
    let started = Instant::now();
    let home = resolve_home_dir(args)?;
    let sse_url = args
        .sse_url
        .clone()
        .unwrap_or_else(|| "http://127.0.0.1:7521/mcp".to_string());

    let mut actions = Vec::new();

    // 1. Non-clobbering `~/.config/panograph/ignore` and `config.toml` (`schema_version = 1`).
    let pano_cfg_dir = home.join(".config").join("panograph");
    actions.push(scaffold_if_absent(
        &home,
        "panograph",
        "global_ignore",
        &pano_cfg_dir.join("ignore"),
        STARTER_IGNORE,
        args.dry_run,
    )?);

    // Sanity-validate our starter config against `UserConfig::from_toml_str`.
    UserConfig::from_toml_str(STARTER_CONFIG)
        .map_err(|e| format!("internal starter config invalid: {e}"))?;
    actions.push(scaffold_if_absent(
        &home,
        "panograph",
        "user_config",
        &pano_cfg_dir.join("config.toml"),
        STARTER_CONFIG,
        args.dry_run,
    )?);

    // 2. Selected agent harnesses.
    let targets: Vec<HarnessTarget> = match args.harness {
        HarnessTarget::All => vec![
            HarnessTarget::Claude,
            HarnessTarget::Agy,
            HarnessTarget::Codex,
            HarnessTarget::Omp,
            HarnessTarget::Opencode,
            HarnessTarget::Pi,
        ],
        single => vec![single],
    };

    for target in targets {
        configure_harness(
            &home,
            target,
            args.mcp_transport,
            &sse_url,
            !args.no_hooks,
            args.dry_run,
            &mut actions,
        )?;
    }

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let report = SetupReport {
        home: home.display().to_string(),
        dry_run: args.dry_run,
        mcp_transport: match args.mcp_transport {
            CliMcpTransport::Stdio => "stdio".to_string(),
            CliMcpTransport::Sse => "sse".to_string(),
        },
        hooks_enabled: !args.no_hooks,
        actions,
        elapsed_ms,
    };

    if wants_json(cli) {
        let freshness = Freshness {
            mode: FreshnessMode::Fresh,
            sync_ms: elapsed_ms as f64,
            dirty_files_synced: 0,
            read_only: args.dry_run,
            legacy_compat: false,
            worktree_overlay: false,
        };
        let env = PanoEnvelope::new(
            "setup",
            Some(format!("{:?}", args.harness).to_ascii_lowercase()),
            report.home.clone(),
            0,
            freshness,
            report,
        );
        return Ok(emit_json(&env));
    }

    println!(
        "Panograph setup {}(home: {})",
        if report.dry_run { "[dry-run] " } else { "" },
        report.home
    );
    println!(
        "  transport: {}  hooks: {}",
        report.mcp_transport,
        if report.hooks_enabled { "enabled" } else { "disabled (--no-hooks)" }
    );
    for a in &report.actions {
        println!(
            "  [{:<21}] {:<8} {:<13} {}",
            a.status, a.harness, a.component, a.path
        );
        if let Some(note) = &a.note {
            println!("      note: {note}");
        }
    }
    Ok(ExitCode::SUCCESS)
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
/// into `~/.hordo/` or `.dotfiles/home/.hordo/`. Never clobber hordo-managed symlinks!
fn detect_hordo_symlink(home: &Path, target: &Path) -> Option<String> {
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

fn configure_harness(
    home: &Path,
    target: HarnessTarget,
    transport: CliMcpTransport,
    sse_url: &str,
    enable_hooks: bool,
    dry_run: bool,
    actions: &mut Vec<SetupAction>,
) -> Result<(), String> {
    let mcp_entry = match transport {
        CliMcpTransport::Stdio => json!({
            "command": "pano",
            "args": ["mcp"]
        }),
        CliMcpTransport::Sse => json!({
            "type": "sse",
            "url": sse_url
        }),
    };

    match target {
        HarnessTarget::Claude => {
            actions.push(upsert_json_mcp(
                home,
                "claude",
                &home.join(".claude.json"),
                &["mcpServers", "panograph"],
                mcp_entry,
                dry_run,
            )?);
            if enable_hooks {
                actions.push(upsert_json_hook(
                    home,
                    "claude",
                    &home.join(".claude").join("settings.json"),
                    "UserPromptSubmit",
                    "pano hook --harness claude --deadline-ms 50",
                    dry_run,
                )?);
            }
        }
        HarnessTarget::Agy => {
            actions.push(upsert_json_mcp(
                home,
                "agy",
                &home.join(".gemini").join("antigravity").join("mcp_config.json"),
                &["mcpServers", "panograph"],
                mcp_entry,
                dry_run,
            )?);
            if enable_hooks {
                actions.push(upsert_json_hook(
                    home,
                    "agy",
                    &home.join(".gemini").join("settings.json"),
                    "BeforeAgent",
                    "pano hook --harness agy --deadline-ms 50",
                    dry_run,
                )?);
            }
        }
        HarnessTarget::Codex => {
            actions.push(upsert_codex_toml_mcp(
                home,
                &home.join(".codex").join("config.toml"),
                transport,
                sse_url,
                dry_run,
            )?);
            if enable_hooks {
                actions.push(upsert_json_hook(
                    home,
                    "codex",
                    &home.join(".codex").join("hooks.json"),
                    "UserPromptSubmit",
                    "pano hook --harness codex --deadline-ms 50",
                    dry_run,
                )?);
            }
        }
        HarnessTarget::Omp => {
            actions.push(upsert_json_mcp(
                home,
                "omp",
                &home.join(".omp").join("agent").join("mcp.json"),
                &["mcpServers", "panograph"],
                mcp_entry,
                dry_run,
            )?);
            if enable_hooks {
                actions.push(upsert_json_hook(
                    home,
                    "omp",
                    &home.join(".omp").join("agent").join("hooks.json"),
                    "UserPromptSubmit",
                    "pano hook --harness omp --deadline-ms 50",
                    dry_run,
                )?);
            }
        }
        HarnessTarget::Opencode => {
            let oc_dir = home.join(".config").join("opencode");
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
                    "command": ["pano", "mcp"],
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
                dry_run,
            )?);
            if enable_hooks {
                actions.push(upsert_json_hook(
                    home,
                    "opencode",
                    &oc_dir.join("hooks.json"),
                    "UserPromptSubmit",
                    "pano hook --harness opencode --deadline-ms 50",
                    dry_run,
                )?);
            }
        }
        HarnessTarget::Pi => {
            actions.push(upsert_json_mcp(
                home,
                "pi",
                &home.join(".pi").join("agent").join("mcp.json"),
                &["mcpServers", "panograph"],
                mcp_entry,
                dry_run,
            )?);
            if enable_hooks {
                actions.push(upsert_json_hook(
                    home,
                    "pi",
                    &home.join(".pi").join("agent").join("hooks.json"),
                    "UserPromptSubmit",
                    "pano hook --harness pi --deadline-ms 50",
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
        note: None,
    })
}

fn upsert_json_hook(
    home: &Path,
    harness: &str,
    path: &Path,
    event_name: &str,
    hook_cmd: &str,
    dry_run: bool,
) -> Result<SetupAction, String> {
    if let Some(link_target) = detect_hordo_symlink(home, path) {
        return Ok(SetupAction {
            harness: harness.to_string(),
            component: "hook".to_string(),
            path: path.display().to_string(),
            status: "skipped_hordo_symlink".to_string(),
            note: Some(format!(
                "hordo-managed symlink -> {link_target}; add `{hook_cmd}` in ~/.dotfiles/home/.hordo/"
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

    let hooks_obj = root
        .as_object_mut()
        .expect("object")
        .entry("hooks")
        .or_insert_with(|| Value::Object(Map::new()));
    if !hooks_obj.is_object() {
        *hooks_obj = Value::Object(Map::new());
    }

    let event_arr = hooks_obj
        .as_object_mut()
        .expect("object")
        .entry(event_name)
        .or_insert_with(|| Value::Array(Vec::new()));
    if !event_arr.is_array() {
        *event_arr = Value::Array(Vec::new());
    }

    let already_installed = event_arr
        .as_array()
        .is_some_and(|arr| arr.iter().any(|entry| entry.to_string().contains("pano hook")));

    if already_installed {
        return Ok(SetupAction {
            harness: harness.to_string(),
            component: "hook".to_string(),
            path: path.display().to_string(),
            status: "unchanged".to_string(),
            note: None,
        });
    }

    let hook_entry = json!({
        "matcher": "",
        "hooks": [
            {
                "type": "command",
                "command": hook_cmd,
                "timeout": 1
            }
        ]
    });
    event_arr
        .as_array_mut()
        .expect("array")
        .push(hook_entry);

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
    transport: CliMcpTransport,
    sse_url: &str,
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
            "[mcp_servers.panograph]\ncommand = \"pano\"\nargs = [\"mcp\"]\n".to_string()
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

    if existing.contains("[mcp_servers.panograph]") {
        return Ok(SetupAction {
            harness: "codex".to_string(),
            component: "mcp".to_string(),
            path: path.display().to_string(),
            status: "unchanged".to_string(),
            note: Some("existing [mcp_servers.panograph] preserved".to_string()),
        });
    }

    let mut next = existing;
    if !next.is_empty() && !next.ends_with('\n') {
        next.push('\n');
    }
    if !next.is_empty() {
        next.push('\n');
    }
    next.push_str(&block);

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

fn parse_lenient_json(raw: &str) -> Option<Value> {
    if let Ok(v) = serde_json::from_str::<Value>(raw) {
        return Some(v);
    }
    // Strip simple `//` full-line comments for `.jsonc`.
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
