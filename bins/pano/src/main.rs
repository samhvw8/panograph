static STDOUT_BYTES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub(crate) fn stdout_bytes_written() -> usize {
    STDOUT_BYTES.load(std::sync::atomic::Ordering::Relaxed)
}

/// Write `text` to stdout cleanly, exiting with code `0` on `BrokenPipe` (`SIGPIPE`)
/// instead of panicking with a Rust backtrace when piped to `head` / `sed -q`.
pub(crate) fn write_stdout(text: &str) {
    use std::io::Write;
    STDOUT_BYTES.fetch_add(text.len(), std::sync::atomic::Ordering::Relaxed);
    let mut out = std::io::stdout().lock();
    if let Err(err) = out.write_all(text.as_bytes()) {
        if err.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
        let _ = writeln!(std::io::stderr(), "error: failed writing stdout: {err}");
        std::process::exit(1);
    }
}

/// Write a single line (appending `\n`) to stdout cleanly, handling `BrokenPipe`.
pub(crate) fn write_stdout_line(line: &str) {
    use std::io::Write;
    STDOUT_BYTES.fetch_add(line.len() + 1, std::sync::atomic::Ordering::Relaxed);
    let mut out = std::io::stdout().lock();
    if let Err(err) = writeln!(out, "{line}") {
        if err.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
        let _ = writeln!(std::io::stderr(), "error: failed writing stdout: {err}");
        std::process::exit(1);
    }
}

macro_rules! out {
    ($($arg:tt)*) => {
        crate::write_stdout(&format!($($arg)*))
    };
}

macro_rules! outln {
    () => {
        crate::write_stdout_line("")
    };
    ($($arg:tt)*) => {
        crate::write_stdout_line(&format!($($arg)*))
    };
}

mod cli;
mod commands;
mod hooks;
mod remote;
mod setup;
mod telemetry_cmd;

use std::env;
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use clap::{CommandFactory, Parser};
use pano_core::{
    DaemonMode, DaemonOptOutReason, EdgeFlags, EdgeKind, FileId, Freshness, FreshnessMode,
    McpTransport, MigrationAction, MigrationPlan, NodeId, NodeKind, PackageId, PanoEnvelope,
    RemoteMode, UpgradeClass, VersionEnvelope,
};
use pano_grammars::{parse_cfml_tags, self_test_all};
use pano_query::{
    CliIgnoreOptions, IndexState, LoadedConfig, StatusReport, WhyIgnoredReport, WorktreeReport,
    load_effective_config, load_env_overrides, status_report, why_ignored_report, worktree_report,
};
use pano_resolve::{
    IndexOptions, IndexReport, OverlayReport, PortableBundleSummary, ResolutionStats, SyncMode,
    SyncOptions, SyncReport, index_project, sync_project,
    sync_worktree_overlay_prefix_with_options,
};
use pano_storage::manifest::CURRENT_MANIFEST_FILE;
use pano_storage::{
    CgSnapshot, CgSnapshotBuilder, ContractPostingInput, CsrEdgeInput, MigrateOptions,
    MigrateOutcome, MigrationRunner, NodeRecord, SnapshotBuildInput,
};
use pano_workspace::{
    GitCheckout, IgnoreLayer, NestedRepoEntry, ResolvedIndex, discover_repo,
    find_enclosing_umbrella, resolve_index_root,
};
use serde::Serialize;

use crate::cli::{
    CheckArgs, Cli, Command, ConfigCommand, IndexArgs, MigrateArgs, SyncArgs, build_cli_overrides,
    resolve_cwd, wants_json,
};

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum MigrateReport {
    UpToDate,
    Pending {
        plan: MigrationPlan,
    },
    Migrated {
        plan: MigrationPlan,
        backups: Vec<String>,
        migrated_files: usize,
        migrated_nodes: usize,
        migrated_edges: usize,
        pruned_legacy: bool,
    },
    UnsupportedNewer {
        required_min_ver: String,
        current_ver: String,
        upgrade_cmd: String,
    },
}

#[derive(Debug, Serialize)]
struct SelfTestGrammarItem {
    language: String,
    root_kind: String,
    node_count: usize,
    has_error: bool,
}

#[derive(Debug, Serialize)]
struct SelfTestCliReport {
    passed: bool,
    grammars_passed: usize,
    grammars_total: usize,
    cfml_tags_ok: bool,
    graph_cg_roundtrip_ok: bool,
    graph_cg_bytes: u64,
    elapsed_ms: f64,
    grammars: Vec<SelfTestGrammarItem>,
}

#[derive(Debug, Serialize)]
struct IndexFullCliReport {
    forced: bool,
    repo_root: String,
    panograph_dir: String,
    epoch: u64,
    nonce: u64,
    files_indexed: usize,
    files_skipped: usize,
    files_excluded: u64,
    packages_discovered: usize,
    nodes_count: usize,
    edges_count: usize,
    contracts_count: usize,
    contract_links_count: usize,
    unresolved_refs_count: usize,
    resolution_stats: ResolutionStats,
    panograph_db_bytes: u64,
    graph_cg_bytes: u64,
    graph_cg_path: String,
    ignore_fingerprint: String,
    repo_fingerprint: String,
    base_commit_oid: String,
    portable_bundle: Option<PortableBundleSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    nested_repos: Vec<NestedRepoEntry>,
    #[serde(default)]
    pruned_worktrees: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    ignored_nested_repos: Vec<String>,
    elapsed_ms: u64,
}

#[derive(Debug, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
enum IndexCliReport {
    Full(Box<IndexFullCliReport>),
    WorktreeOverlay {
        worktree_root: String,
        main_root: String,
        base_epoch: u64,
        base_nonce: u64,
        overlay_seq: u32,
        changed_files: usize,
        deleted_files: usize,
        overlay_nodes: usize,
        overlay_edges: usize,
        tombstoned_nodes: usize,
        pinned_base_path: String,
        overlay_path: String,
        pinned_base_bytes: u64,
        overlay_cg_bytes: u64,
        elapsed_ms: u64,
    },
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum SyncCliReport {
    Project {
        mode: SyncMode,
        worktree_overlay: bool,
        epoch: u64,
        delta_seq: u32,
        dirty_files_synced: usize,
        added_files: usize,
        modified_files: usize,
        deleted_files: usize,
        early_cutoff_files: usize,
        re_resolved_files: usize,
        ignore_fingerprint_changed: bool,
        delta_bytes: usize,
        gc_removed_count: usize,
        elapsed_ms: u64,
    },
    WorktreeOverlay {
        mode: &'static str,
        worktree_overlay: bool,
        worktree_root: String,
        main_root: String,
        base_epoch: u64,
        base_nonce: u64,
        overlay_seq: u32,
        dirty_files_synced: usize,
        changed_files: usize,
        deleted_files: usize,
        overlay_nodes: usize,
        overlay_edges: usize,
        tombstoned_nodes: usize,
        pinned_base_path: String,
        overlay_path: String,
        pinned_base_bytes: u64,
        overlay_cg_bytes: u64,
        elapsed_ms: u64,
    },
}

fn print_version_plain(env_ver: &VersionEnvelope) {
    outln!(
        "pano {} (min_reader={}, db_schema={}, cg_format={}, extractor_abi={}, framework_dsl={}, cli_json={}, mcp_schema={})",
        env_ver.binary_semver,
        env_ver.min_reader_ver,
        env_ver.db_schema_ver,
        env_ver.cg_format_ver,
        env_ver.extractor_abi_ver,
        env_ver.framework_dsl_ver,
        env_ver.cli_json_ver,
        env_ver.mcp_schema_ver,
    );
}

fn try_fast_dispatch() -> Option<ExitCode> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() == 1 && matches!(args[0].as_str(), "version" | "-V" | "--version") {
        let env_ver = VersionEnvelope::current();
        print_version_plain(&env_ver);
        return Some(ExitCode::SUCCESS);
    }

    if args.first().map(String::as_str) == Some("hook") {
        let mut kind = crate::cli::HookSubcommand::Prompt;
        let mut harness = crate::cli::HookHarness::Claude;
        let mut deadline_ms = 50u64;
        let mut i = 1;
        if let Some(sub) = args.get(1).map(String::as_str) {
            match sub {
                "session-start" => {
                    kind = crate::cli::HookSubcommand::SessionStart;
                    i = 2;
                }
                "prompt" => {
                    kind = crate::cli::HookSubcommand::Prompt;
                    i = 2;
                }
                "pre-tool" => {
                    kind = crate::cli::HookSubcommand::PreTool;
                    i = 2;
                }
                _ => {}
            }
        }
        while i < args.len() {
            match args[i].as_str() {
                "--harness" => {
                    let val = args.get(i + 1)?;
                    harness = match val.as_str() {
                        "claude" => crate::cli::HookHarness::Claude,
                        "agy" => crate::cli::HookHarness::Agy,
                        "codex" => crate::cli::HookHarness::Codex,
                        "omp" => crate::cli::HookHarness::Omp,
                        "opencode" => crate::cli::HookHarness::Opencode,
                        "pi" => crate::cli::HookHarness::Pi,
                        "cursor" => crate::cli::HookHarness::Cursor,
                        "gemini" => crate::cli::HookHarness::Gemini,
                        _ => return None,
                    };
                    i += 2;
                }
                "--deadline-ms" => {
                    deadline_ms = args.get(i + 1)?.parse().ok()?;
                    i += 2;
                }
                "--no-daemon" => {
                    i += 1;
                }
                _ => return None,
            }
        }
        return Some(hooks::run_hook_dispatch(None, kind, harness, deadline_ms));
    }

    None
}

fn main() -> ExitCode {
    if let Some(code) = try_fast_dispatch() {
        return code;
    }

    let cli = Cli::parse();

    if cli.version {
        return run_version(&cli);
    }

    let started = Instant::now();
    let code = match &cli.command {
        None => {
            if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
                match commands::run_bare_tui(&cli) {
                    Ok(code) => code,
                    Err(err) => fail(&cli, "tui", &err),
                }
            } else {
                let mut cmd = Cli::command();
                let _ = cmd.print_help();
                outln!();
                ExitCode::SUCCESS
            }
        }
        Some(Command::Version) => run_version(&cli),
        Some(Command::Find(args)) => match commands::run_find(&cli, args) {
            Ok(code) => code,
            Err(err) => fail(&cli, "find", &err),
        },
        Some(Command::Blast(args)) => match commands::run_blast(&cli, args) {
            Ok(code) => code,
            Err(err) => fail(&cli, "blast", &err),
        },
        Some(Command::Simulate(args)) => {
            match commands::run_blast(&cli, &args.to_blast_args()) {
                Ok(code) => code,
                Err(err) => fail(&cli, "blast", &err),
            }
        }
        Some(Command::Status) => match run_check(&cli, &CheckArgs::status_only()) {
            Ok(code) => code,
            Err(err) => fail(&cli, "check", &err),
        },
        Some(Command::Check(args)) => match run_check(&cli, args) {
            Ok(code) => code,
            Err(err) => fail(&cli, "check", &err),
        },
        Some(Command::Map(args)) => match commands::run_map(&cli, args) {
            Ok(code) => code,
            Err(err) => fail(&cli, "map", &err),
        },
        Some(Command::Viz(args)) => match commands::run_viz(&cli, args) {
            Ok(code) => code,
            Err(err) => fail(&cli, "viz", &err),
        },
        Some(Command::Tui(args)) => match commands::run_tui(&cli, args) {
            Ok(code) => code,
            Err(err) => fail(&cli, "tui", &err),
        },
        Some(Command::Setup(args)) => match setup::run_setup(&cli, args) {
            Ok(code) => code,
            Err(err) => fail(&cli, "setup", &err),
        },
        Some(Command::Telemetry(args)) => match telemetry_cmd::run_telemetry(&cli, args) {
            Ok(code) => code,
            Err(err) => fail(&cli, "telemetry", &err),
        },
        Some(Command::Index(args)) => match run_index(&cli, args) {
            Ok(code) => code,
            Err(err) => fail(&cli, "index", &err),
        },
        Some(Command::Sync(args)) => match run_sync(&cli, args) {
            Ok(code) => code,
            Err(err) => fail(&cli, "sync", &err),
        },
        Some(Command::Migrate(args)) => match run_migrate(&cli, args) {
            Ok(code) => code,
            Err(err) => fail(&cli, "migrate", &err),
        },
        Some(Command::Config(args)) => match &args.command {
            ConfigCommand::Show => match run_config_show(&cli) {
                Ok(code) => code,
                Err(err) => fail(&cli, "config show", &err),
            },
        },
        Some(Command::Publish(args)) => match remote::run_publish(&cli, args) {
            Ok(code) => code,
            Err(err) => fail(&cli, "publish", &err),
        },
        Some(Command::Mcp(args)) => match commands::run_mcp(&cli, args) {
            Ok(code) => code,
            Err(err) => fail(&cli, "mcp", &err),
        },
        Some(Command::Daemon(args)) => match commands::run_daemon(&cli, args) {
            Ok(code) => code,
            Err(err) => fail(&cli, "daemon", &err),
        },
        Some(Command::Hook(args)) => hooks::run_hook(&cli, args),
    };
    record_cli_telemetry(&cli, started);
    code
}

fn record_cli_telemetry(cli: &Cli, started: Instant) {
    let Some(cmd) = &cli.command else {
        return;
    };
    let (op, raw_query): (&str, Option<String>) = match cmd {
        Command::Find(a) => ("find", Some(a.expr.join(" "))),
        Command::Blast(a) => ("blast", Some(a.expr.join(" "))),
        Command::Simulate(a) => ("simulate", Some(a.expr.join(" "))),
        Command::Check(_) | Command::Status => ("check", None),
        Command::Map(_) => ("map", None),
        Command::Viz(a) => ("viz", (!a.expr.is_empty()).then(|| a.expr.join(" "))),
        Command::Setup(_) => ("setup", None),
        Command::Index(_) => ("index", None),
        Command::Sync(_) => ("sync", None),
        Command::Version
        | Command::Tui(_)
        | Command::Migrate(_)
        | Command::Config(_)
        | Command::Publish(_)
        | Command::Mcp(_)
        | Command::Daemon(_)
        | Command::Hook(_)
        | Command::Telemetry(_) => return,
    };
    let cfg = telemetry_cmd::load_telemetry_config_fast();
    if !pano_storage::is_telemetry_enabled(&cfg) {
        return;
    }
    let repo_tag = resolve_cwd(cli)
        .ok()
        .map(|p| pano_core::repo_telemetry_tag(&p));
    let preds = raw_query
        .as_deref()
        .map(pano_core::extract_query_predicates)
        .unwrap_or_default();
    let scrubbed_q = if cfg.record_queries {
        raw_query
            .as_deref()
            .map(pano_core::scrub_telemetry_query)
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    let ev = pano_core::TelemetryEvent {
        ts: pano_storage::now_unix_secs(),
        v: pano_core::TELEMETRY_SCHEMA_VERSION,
        src: "cli".to_string(),
        op: op.to_string(),
        harness: env::var("HORDO_HARNESS").ok().filter(|s| !s.is_empty()),
        repo: repo_tag,
        ms: pano_core::TelemetryEvent::round_ms(started.elapsed().as_secs_f64() * 1000.0),
        fresh: None,
        hits: None,
        bytes: stdout_bytes_written(),
        seen_saved: 0,
        preds,
        q: scrubbed_q,
    };
    pano_storage::record_event_direct(&cfg, &ev);
}

pub(crate) fn resolve_remote_token(cli: &Cli, token_env: Option<&str>) -> Option<String> {
    if let Some(tok) = &cli.token {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Some(env_name) = token_env {
        if let Ok(val) = env::var(env_name) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    env::var("PANO_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn run_version(cli: &Cli) -> ExitCode {
    let env_ver = VersionEnvelope::current();
    if wants_json(cli) {
        let repo_root = cli
            .repo
            .as_deref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let envelope = PanoEnvelope::new(
            "version",
            None,
            repo_root,
            0,
            Freshness::default(),
            env_ver,
        );
        emit_json(&envelope)
    } else {
        print_version_plain(&env_ver);
        ExitCode::SUCCESS
    }
}

fn run_check(cli: &Cli, args: &CheckArgs) -> Result<ExitCode, String> {
    if args.self_test {
        return run_self_test(cli);
    }

    if args.has_query_checks() {
        return commands::run_check_query(cli, args);
    }

    let cwd = resolve_cwd(cli)?;

    if args.worktree {
        let report = worktree_report(&cwd).map_err(|e| e.to_string())?;
        if cli.json {
            let freshness = Freshness {
                mode: FreshnessMode::Fresh,
                sync_ms: report.total_us as f64 / 1000.0,
                dirty_files_synced: 0,
                read_only: false,
                legacy_compat: false,
                worktree_overlay: report.checkout.is_worktree(),
            };
            let envelope = PanoEnvelope::new(
                "check",
                Some("worktree".to_string()),
                report.repo_root.clone(),
                0,
                freshness,
                report,
            );
            return Ok(emit_json(&envelope));
        }
        print_worktree_report(&report);
        return Ok(ExitCode::SUCCESS);
    }

    let env_overrides = load_env_overrides().map_err(|e| e.to_string())?;
    let cli_overrides = build_cli_overrides(cli);
    let discovery = discover_repo(&cwd).map_err(|e| e.to_string())?;
    let loaded = load_effective_config(Some(discovery.root()), &env_overrides, &cli_overrides)
        .map_err(|e| e.to_string())?;

    if let Some(target_path) = &args.why_ignored {
        let cli_opts = CliIgnoreOptions::from_effective_config(&loaded.effective);
        let report = why_ignored_report(&cwd, target_path, &loaded.effective, &cli_opts)
            .map_err(|e| e.to_string())?;
        if cli.json {
            let freshness = Freshness {
                mode: FreshnessMode::Fresh,
                sync_ms: report.timing_us as f64 / 1000.0,
                dirty_files_synced: 0,
                read_only: false,
                legacy_compat: false,
                worktree_overlay: discovery.checkout.is_worktree(),
            };
            let envelope = PanoEnvelope::new(
                "check",
                Some(format!("why-ignored:{}", report.path)),
                report.repo_root.clone(),
                0,
                freshness,
                report,
            );
            return Ok(emit_json(&envelope));
        }
        print_why_ignored_report(&report);
        return Ok(ExitCode::SUCCESS);
    }

    let report = status_report(&cwd, &loaded.effective).map_err(|e| e.to_string())?;
    let dirty_ro = report.read_only
        && !report.legacy_compat
        && pano_resolve::has_unsynced_changes(&cwd, &loaded.effective).unwrap_or(false);
    let mode = if report.read_only || report.legacy_compat {
        FreshnessMode::ReadOnly
    } else if matches!(report.index, IndexState::NotIndexed)
        || pano_resolve::has_unsynced_changes(&cwd, &loaded.effective).unwrap_or(true)
    {
        FreshnessMode::NotSynced
    } else {
        FreshnessMode::Fresh
    };
    if cli.json {
        let freshness = Freshness {
            mode,
            sync_ms: report.timing_us as f64 / 1000.0,
            dirty_files_synced: 0,
            read_only: report.read_only,
            legacy_compat: report.legacy_compat,
            worktree_overlay: report.worktree_overlay,
        };
        let mut envelope = PanoEnvelope::new(
            "check",
            Some("status".to_string()),
            report.repo_root.clone(),
            report.snapshot_epoch,
            freshness,
            report,
        );
        if dirty_ro {
            envelope = envelope.with_warning(
                "repository or index is read-only; working tree has unsynced changes",
            );
        }
        if let IndexState::LegacyCodegraph(ref legacy) = envelope.data.index {
            let hint = legacy.hint.clone();
            envelope = envelope.with_warning(hint);
        }
        return Ok(emit_json(&envelope));
    }

    print_status_report(&report, mode);
    if dirty_ro {
        outln!("WARN: repository or index is read-only; working tree has unsynced changes");
    }
    Ok(ExitCode::SUCCESS)
}

fn run_self_test(cli: &Cli) -> Result<ExitCode, String> {
    let started = Instant::now();
    let grammar_report = self_test_all().map_err(|e| e.to_string())?;

    let cfml_snippet = b"<cfcomponent><cffunction name=\"ping\"><cfquery name=\"q\">SELECT 1</cfquery></cffunction></cfcomponent>";
    let cfml_tree = parse_cfml_tags(cfml_snippet).map_err(|e| e.to_string())?;
    let cfml_tags_ok = !cfml_tree.root_node().has_error();
    if !cfml_tags_ok {
        return Err("CFML tag grammar self-test produced syntax errors".to_string());
    }

    let graph_cg_bytes = verify_graph_cg_roundtrip()?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

    let grammars: Vec<SelfTestGrammarItem> = grammar_report
        .entries
        .into_iter()
        .map(|e| SelfTestGrammarItem {
            language: e.language.as_str().to_string(),
            root_kind: e.root_kind.to_string(),
            node_count: e.node_count,
            has_error: e.has_error,
        })
        .collect();

    let passed = grammar_report.passed == grammar_report.total && cfml_tags_ok;
    let report = SelfTestCliReport {
        passed,
        grammars_passed: grammar_report.passed,
        grammars_total: grammar_report.total,
        cfml_tags_ok,
        graph_cg_roundtrip_ok: true,
        graph_cg_bytes,
        elapsed_ms,
        grammars,
    };

    if cli.json {
        let freshness = Freshness {
            mode: FreshnessMode::Fresh,
            sync_ms: elapsed_ms,
            dirty_files_synced: 0,
            read_only: true,
            legacy_compat: false,
            worktree_overlay: false,
        };
        let repo_root = cli
            .repo
            .as_deref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let envelope = PanoEnvelope::new(
            "check",
            Some("self-test".to_string()),
            repo_root,
            0,
            freshness,
            report,
        );
        let code = emit_json(&envelope);
        return Ok(if passed { code } else { ExitCode::from(1) });
    }

    print_self_test_report(&report);
    Ok(if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn verify_graph_cg_roundtrip() -> Result<u64, String> {
    struct TempFileGuard(PathBuf);
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = env::temp_dir().join(format!(
        "pano-selftest-{}-{seq}.cg",
        std::process::id()
    ));
    let _guard = TempFileGuard(tmp_path.clone());

    let n1 = NodeId(1);
    let n2 = NodeId(2);
    let f1 = FileId(1);
    let f2 = FileId(2);

    let input = SnapshotBuildInput {
        epoch: 1,
        nonce: 0x5041_4E4F_5345_4C46,
        repo_fingerprint: [0x11; 32],
        base_commit_oid: [0x22; 20],
        pkg_count: 1,
        files: vec![(f1, "src/alpha.ts".to_string()), (f2, "src/beta.ts".to_string())],
        nodes: vec![
            NodeRecord {
                nid: n1,
                file_id: f1,
                pkg_id: PackageId(0),
                kind: NodeKind::Function,
                lang: 1,
                flags: 0,
                arity: 0,
                start_line: 1,
                end_line: 4,
                name: "alpha".to_string(),
                qualified_name: "src/alpha.ts::alpha".to_string(),
            },
            NodeRecord {
                nid: n2,
                file_id: f2,
                pkg_id: PackageId(0),
                kind: NodeKind::Function,
                lang: 1,
                flags: 0,
                arity: 1,
                start_line: 1,
                end_line: 3,
                name: "beta".to_string(),
                qualified_name: "src/beta.ts::beta".to_string(),
            },
        ],
        edges: vec![CsrEdgeInput::new(
            n1,
            n2,
            EdgeKind::Calls,
            EdgeFlags::empty(),
            2,
        )],
        contracts: vec![ContractPostingInput {
            contract_key: "http:GET:/health".to_string(),
            nid: n1,
        }],
        is_portable: false,
    };

    let header = CgSnapshotBuilder::write_atomic(&input, &tmp_path)
        .map_err(|e| format!("graph.cg write failed: {e}"))?;
    let snap = CgSnapshot::open(&tmp_path).map_err(|e| format!("graph.cg mmap open failed: {e}"))?;

    if snap.node_count() != 2 || snap.edge_count() != 1 {
        return Err(format!(
            "graph.cg round-trip count mismatch: nodes={} edges={}",
            snap.node_count(),
            snap.edge_count()
        ));
    }
    let got_n1 = snap
        .get_node(n1)
        .ok_or_else(|| "graph.cg missing node 1".to_string())?;
    if got_n1.name != "alpha" {
        return Err(format!("graph.cg node 1 name mismatch: {}", got_n1.name));
    }
    let fwd = snap.forward_neighbors(n1);
    if fwd.len() != 1 || fwd[0].peer != n2 || fwd[0].kind != EdgeKind::Calls {
        return Err("graph.cg forward CSR lookup mismatch".to_string());
    }
    let rev = snap.reverse_neighbors(n2);
    if rev.len() != 1 || rev[0].peer != n1 {
        return Err("graph.cg reverse CSR lookup mismatch".to_string());
    }
    if !snap.lookup_exact("alpha").contains(&n1) {
        return Err("graph.cg FST exact lookup mismatch".to_string());
    }
    if !snap.lookup_contract("http:GET:/health").contains(&n1) {
        return Err("graph.cg FST contract lookup mismatch".to_string());
    }

    Ok(header.file_len)
}

fn file_bytes(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn run_index(cli: &Cli, args: &IndexArgs) -> Result<ExitCode, String> {
    let cwd = resolve_cwd(cli)?;
    let discovery = discover_repo(&cwd).map_err(|e| e.to_string())?;
    let env_overrides = load_env_overrides().map_err(|e| e.to_string())?;
    let cli_overrides = build_cli_overrides(cli);
    let loaded = load_effective_config(Some(discovery.root()), &env_overrides, &cli_overrides)
        .map_err(|e| e.to_string())?;

    if !args.portable
        && let Ok(ResolvedIndex::WorktreeOverlay {
            wt_root,
            base_root,
            base_prefix,
            ..
        }) = resolve_index_root(&cwd)
        && base_root
            .join(".panograph")
            .join(CURRENT_MANIFEST_FILE)
            .is_file()
    {
        let overlay = sync_worktree_overlay_prefix_with_options(
            &wt_root,
            &base_root,
            base_prefix.as_deref(),
            &loaded.effective,
            None,
        )
        .map_err(|e| e.to_string())?;
        return emit_index_overlay(cli, overlay);
    }

    if !discovery.root().join(".panograph").join(CURRENT_MANIFEST_FILE).is_file()
        && let Some((umb_root, _pfx)) = find_enclosing_umbrella(discovery.root())
        && !cli.json
    {
        eprintln!(
            "note: enclosing umbrella index exists at {}/.panograph/; local index at {}/.panograph/ will take precedence inside this repo",
            umb_root.display(),
            discovery.root().display()
        );
    }

    let portable_out = if args.portable {
        Some(
            args.out
                .clone()
                .unwrap_or_else(|| discovery.root().join(".panograph").join("portable.tar.zst")),
        )
    } else {
        None
    };

    let opts = IndexOptions {
        portable_out,
        commit_oid_override: args.commit.clone(),
        ..IndexOptions::default()
    };
    let report = index_project(discovery.root(), &loaded.effective, &opts)
        .map_err(|e| e.to_string())?;
    emit_index_full(cli, args.force, report)
}

fn emit_index_full(cli: &Cli, forced: bool, report: IndexReport) -> Result<ExitCode, String> {
    let db_bytes = file_bytes(&report.panograph_dir.join("panograph.db"));
    let graph_path = report
        .panograph_dir
        .join("snapshots")
        .join(format!("graph.{}.cg", report.epoch));
    let graph_bytes = file_bytes(&graph_path);

    let out = IndexCliReport::Full(Box::new(IndexFullCliReport {
        forced,
        repo_root: report.repo_root.display().to_string(),
        panograph_dir: report.panograph_dir.display().to_string(),
        epoch: report.epoch,
        nonce: report.nonce,
        files_indexed: report.files_indexed,
        files_skipped: report.files_skipped,
        files_excluded: report.files_excluded,
        packages_discovered: report.packages_discovered,
        nodes_count: report.nodes_count,
        edges_count: report.edges_count,
        contracts_count: report.contracts_count,
        contract_links_count: report.contract_links_count,
        unresolved_refs_count: report.unresolved_refs_count,
        resolution_stats: report.resolution_stats,
        panograph_db_bytes: db_bytes,
        graph_cg_bytes: graph_bytes,
        graph_cg_path: graph_path.display().to_string(),
        ignore_fingerprint: report.ignore_fingerprint,
        repo_fingerprint: report.repo_fingerprint,
        base_commit_oid: report.base_commit_oid,
        portable_bundle: report.portable_bundle,
        nested_repos: report.nested_repos,
        pruned_worktrees: report.pruned_worktrees,
        ignored_nested_repos: report.ignored_nested_repos,
        elapsed_ms: report.elapsed_ms,
    }));

    if cli.json {
        let freshness = Freshness {
            mode: FreshnessMode::Synced,
            sync_ms: report.elapsed_ms as f64,
            dirty_files_synced: u32::try_from(report.files_indexed).unwrap_or(u32::MAX),
            read_only: false,
            legacy_compat: false,
            worktree_overlay: false,
        };
        let envelope = PanoEnvelope::new(
            "index",
            None,
            report.repo_root.display().to_string(),
            report.epoch,
            freshness,
            out,
        );
        return Ok(emit_json(&envelope));
    }

    print_index_report(&out);
    Ok(ExitCode::SUCCESS)
}

fn emit_index_overlay(cli: &Cli, overlay: OverlayReport) -> Result<ExitCode, String> {
    let pinned_base_bytes = file_bytes(&overlay.pinned_base_path);
    let overlay_cg_bytes = file_bytes(&overlay.overlay_path);
    let dirty = overlay.changed_files.saturating_add(overlay.deleted_files);

    let out = IndexCliReport::WorktreeOverlay {
        worktree_root: overlay.worktree_root.display().to_string(),
        main_root: overlay.main_root.display().to_string(),
        base_epoch: overlay.base_epoch,
        base_nonce: overlay.base_nonce,
        overlay_seq: overlay.overlay_seq,
        changed_files: overlay.changed_files,
        deleted_files: overlay.deleted_files,
        overlay_nodes: overlay.overlay_nodes,
        overlay_edges: overlay.overlay_edges,
        tombstoned_nodes: overlay.tombstoned_nodes,
        pinned_base_path: overlay.pinned_base_path.display().to_string(),
        overlay_path: overlay.overlay_path.display().to_string(),
        pinned_base_bytes,
        overlay_cg_bytes,
        elapsed_ms: overlay.elapsed_ms,
    };

    if cli.json {
        let freshness = Freshness {
            mode: FreshnessMode::Synced,
            sync_ms: overlay.elapsed_ms as f64,
            dirty_files_synced: u32::try_from(dirty).unwrap_or(u32::MAX),
            read_only: false,
            legacy_compat: false,
            worktree_overlay: true,
        };
        let envelope = PanoEnvelope::new(
            "index",
            Some("worktree_overlay".to_string()),
            overlay.worktree_root.display().to_string(),
            overlay.base_epoch,
            freshness,
            out,
        );
        return Ok(emit_json(&envelope));
    }

    print_index_report(&out);
    Ok(ExitCode::SUCCESS)
}

fn run_sync(cli: &Cli, args: &SyncArgs) -> Result<ExitCode, String> {
    let cwd = resolve_cwd(cli)?;
    let resolved = resolve_index_root(&cwd).map_err(|e| e.to_string())?;
    let env_overrides = load_env_overrides().map_err(|e| e.to_string())?;
    let cli_overrides = build_cli_overrides(cli);
    let sync_target = match &resolved {
        ResolvedIndex::WorktreeOverlay { wt_root, .. } => wt_root.as_path(),
        ResolvedIndex::UmbrellaChild { umbrella_root, .. } => umbrella_root.as_path(),
        _ => resolved.discovery().root(),
    };
    let loaded = load_effective_config(Some(sync_target), &env_overrides, &cli_overrides)
        .map_err(|e| e.to_string())?;

    if let ResolvedIndex::WorktreeOverlay {
        wt_root,
        base_root,
        base_prefix,
        ..
    } = &resolved
        && base_root
            .join(".panograph")
            .join(CURRENT_MANIFEST_FILE)
            .is_file()
    {
        let overlay = sync_worktree_overlay_prefix_with_options(
            wt_root,
            base_root,
            base_prefix.as_deref(),
            &loaded.effective,
            None,
        )
        .map_err(|e| e.to_string())?;
        return emit_sync_overlay(cli, overlay);
    }

    let opts = SyncOptions {
        force_compact: args.force_compact,
        ..SyncOptions::default()
    };
    let report = sync_project(sync_target, &loaded.effective, &opts).map_err(|e| e.to_string())?;
    emit_sync_project(cli, sync_target, report)
}

fn emit_sync_project(cli: &Cli, repo_root: &Path, report: SyncReport) -> Result<ExitCode, String> {
    let dirty = report
        .added_files
        .saturating_add(report.modified_files)
        .saturating_add(report.deleted_files);

    let out = SyncCliReport::Project {
        mode: report.mode,
        worktree_overlay: false,
        epoch: report.epoch,
        delta_seq: report.delta_seq,
        dirty_files_synced: dirty,
        added_files: report.added_files,
        modified_files: report.modified_files,
        deleted_files: report.deleted_files,
        early_cutoff_files: report.early_cutoff_files,
        re_resolved_files: report.re_resolved_files,
        ignore_fingerprint_changed: report.ignore_fingerprint_changed,
        delta_bytes: report.delta_bytes,
        gc_removed_count: report.gc_removed_count,
        elapsed_ms: report.elapsed_ms,
    };

    if cli.json {
        let freshness = Freshness {
            mode: if report.mode == SyncMode::NoOp {
                FreshnessMode::Fresh
            } else {
                FreshnessMode::Synced
            },
            sync_ms: report.elapsed_ms as f64,
            dirty_files_synced: u32::try_from(dirty).unwrap_or(u32::MAX),
            read_only: false,
            legacy_compat: false,
            worktree_overlay: false,
        };
        let envelope = PanoEnvelope::new(
            "sync",
            None,
            repo_root.display().to_string(),
            report.epoch,
            freshness,
            out,
        );
        return Ok(emit_json(&envelope));
    }

    print_sync_report(repo_root, &out);
    Ok(ExitCode::SUCCESS)
}

fn emit_sync_overlay(cli: &Cli, overlay: OverlayReport) -> Result<ExitCode, String> {
    let pinned_base_bytes = file_bytes(&overlay.pinned_base_path);
    let overlay_cg_bytes = file_bytes(&overlay.overlay_path);
    let dirty = overlay.changed_files.saturating_add(overlay.deleted_files);
    let wt_root = overlay.worktree_root.clone();

    let out = SyncCliReport::WorktreeOverlay {
        mode: "worktree_overlay",
        worktree_overlay: true,
        worktree_root: wt_root.display().to_string(),
        main_root: overlay.main_root.display().to_string(),
        base_epoch: overlay.base_epoch,
        base_nonce: overlay.base_nonce,
        overlay_seq: overlay.overlay_seq,
        dirty_files_synced: dirty,
        changed_files: overlay.changed_files,
        deleted_files: overlay.deleted_files,
        overlay_nodes: overlay.overlay_nodes,
        overlay_edges: overlay.overlay_edges,
        tombstoned_nodes: overlay.tombstoned_nodes,
        pinned_base_path: overlay.pinned_base_path.display().to_string(),
        overlay_path: overlay.overlay_path.display().to_string(),
        pinned_base_bytes,
        overlay_cg_bytes,
        elapsed_ms: overlay.elapsed_ms,
    };

    if cli.json {
        let freshness = Freshness {
            mode: FreshnessMode::Synced,
            sync_ms: overlay.elapsed_ms as f64,
            dirty_files_synced: u32::try_from(dirty).unwrap_or(u32::MAX),
            read_only: false,
            legacy_compat: false,
            worktree_overlay: true,
        };
        let envelope = PanoEnvelope::new(
            "sync",
            Some("worktree_overlay".to_string()),
            wt_root.display().to_string(),
            overlay.base_epoch,
            freshness,
            out,
        );
        return Ok(emit_json(&envelope));
    }

    print_sync_report(&wt_root, &out);
    Ok(ExitCode::SUCCESS)
}

fn run_migrate(cli: &Cli, args: &MigrateArgs) -> Result<ExitCode, String> {
    let cwd = resolve_cwd(cli)?;
    let discovery = discover_repo(&cwd).map_err(|e| e.to_string())?;
    let repo_root = discovery.root();

    let runner = MigrationRunner::default();
    let outcome = runner
        .run(
            repo_root,
            MigrateOptions {
                check: args.check,
                dry_run: args.dry_run,
                prune_legacy: args.prune_legacy,
            },
        )
        .map_err(|e| e.to_string())?;

    let exit_code = match &outcome {
        MigrateOutcome::UpToDate | MigrateOutcome::Migrated { .. } => ExitCode::SUCCESS,
        MigrateOutcome::Pending { .. } => {
            if args.check {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        MigrateOutcome::UnsupportedNewer { .. } => ExitCode::from(1),
    };

    let report = match outcome {
        MigrateOutcome::UpToDate => MigrateReport::UpToDate,
        MigrateOutcome::Pending { plan } => MigrateReport::Pending { plan },
        MigrateOutcome::Migrated {
            plan,
            backups,
            migrated_files,
            migrated_nodes,
            migrated_edges,
            pruned_legacy,
        } => MigrateReport::Migrated {
            plan,
            backups: backups.into_iter().map(|p| p.display().to_string()).collect(),
            migrated_files,
            migrated_nodes,
            migrated_edges,
            pruned_legacy,
        },
        MigrateOutcome::UnsupportedNewer {
            required_min_ver,
            current_ver,
            upgrade_cmd,
        } => MigrateReport::UnsupportedNewer {
            required_min_ver,
            current_ver,
            upgrade_cmd,
        },
    };

    if cli.json {
        let envelope = PanoEnvelope::new(
            "migrate",
            None,
            repo_root.display().to_string(),
            0,
            Freshness::default(),
            report,
        );
        let json_code = emit_json(&envelope);
        return Ok(if json_code == ExitCode::SUCCESS {
            exit_code
        } else {
            json_code
        });
    }

    print_migrate_report(repo_root, &report, args.check, args.dry_run);
    Ok(exit_code)
}

fn run_config_show(cli: &Cli) -> Result<ExitCode, String> {
    let cwd = resolve_cwd(cli)?;
    let discovery = discover_repo(&cwd).map_err(|e| e.to_string())?;
    let env_overrides = load_env_overrides().map_err(|e| e.to_string())?;
    let cli_overrides = build_cli_overrides(cli);

    let loaded = load_effective_config(Some(discovery.root()), &env_overrides, &cli_overrides)
        .map_err(|e| e.to_string())?;

    if cli.json {
        let envelope = PanoEnvelope::new(
            "config show",
            None,
            discovery.root().display().to_string(),
            0,
            Freshness::default(),
            loaded,
        );
        return Ok(emit_json(&envelope));
    }

    print_config_report(&loaded);
    Ok(ExitCode::SUCCESS)
}

fn fail(cli: &Cli, command: &str, err: &str) -> ExitCode {
    if wants_json(cli) {
        let low = err.to_ascii_lowercase();
        let err_read_only = low.contains("permission denied")
            || low.contains("read-only")
            || low.contains("readonly");
        let (repo_root, epoch, read_only, worktree_overlay) = resolve_cwd(cli)
            .ok()
            .and_then(|cwd| discover_repo(&cwd).ok())
            .map(|disc| {
                let root_str = disc.root().display().to_string();
                let is_wt = disc.checkout.is_worktree();
                let manifest_epoch = pano_storage::manifest::CurrentManifest::read_from(
                    &disc.root().join(".panograph").join(CURRENT_MANIFEST_FILE),
                )
                .ok()
                .map_or(0, |m| m.epoch);
                let ro = err_read_only
                    || fs::metadata(disc.root().join(".panograph"))
                        .map(|m| m.permissions().readonly())
                        .unwrap_or(false)
                    || fs::metadata(disc.root())
                        .map(|m| m.permissions().readonly())
                        .unwrap_or(false);
                (root_str, manifest_epoch, ro, is_wt)
            })
            .unwrap_or_else(|| {
                (
                    cli.repo
                        .as_deref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                    0,
                    err_read_only,
                    false,
                )
            });
        let freshness = Freshness {
            mode: if read_only {
                FreshnessMode::ReadOnly
            } else {
                FreshnessMode::NotSynced
            },
            sync_ms: 0.0,
            dirty_files_synced: 0,
            read_only,
            legacy_compat: false,
            worktree_overlay,
        };
        let envelope = PanoEnvelope::new(
            command,
            None,
            repo_root,
            epoch,
            freshness,
            serde_json::json!({ "error": err }),
        )
        .with_warning(err);
        let _ = emit_json(&envelope);
    } else {
        eprintln!("error: {err}");
    }
    ExitCode::from(1)
}

pub(crate) fn emit_json<T: Serialize>(envelope: &PanoEnvelope<T>) -> ExitCode {
    match envelope.to_json_string() {
        Ok(out) => {
            write_stdout_line(&out);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: failed to serialize JSON envelope: {err}");
            ExitCode::from(1)
        }
    }
}

fn print_worktree_report(report: &WorktreeReport) {
    outln!("repo_root: {}", report.repo_root);
    match &report.checkout {
        GitCheckout::MainCheckout { git_dir, .. } => {
            outln!("checkout: main_checkout");
            outln!("git_dir: {}", git_dir.display());
        }
        GitCheckout::LinkedWorktree {
            main_root,
            git_dir,
            common_dir,
            worktree_name,
            ..
        } => {
            outln!("checkout: linked_worktree ({worktree_name})");
            outln!("main_root: {}", main_root.display());
            outln!("git_dir: {}", git_dir.display());
            outln!("common_dir: {}", common_dir.display());
        }
        GitCheckout::BareWorktree {
            git_dir,
            common_dir,
            worktree_name,
            ..
        } => {
            outln!("checkout: bare_worktree ({worktree_name})");
            outln!("git_dir: {}", git_dir.display());
            outln!("common_dir: {}", common_dir.display());
        }
        GitCheckout::Submodule { git_dir, .. } => {
            outln!("checkout: submodule");
            outln!("git_dir: {}", git_dir.display());
        }
        GitCheckout::NotGitRepo { .. } => {
            outln!("checkout: not_git_repo");
        }
    }
    outln!("repo_fingerprint: {}", report.repo_fingerprint);
    outln!(
        "head_oid: {}",
        report.head_oid.as_deref().unwrap_or("<none>")
    );
    outln!(
        "timing_us: git={} total={}",
        report.git_detection_us, report.total_us
    );
    outln!("packages ({}):", report.packages.len());
    for pkg in &report.packages {
        let root_display = if pkg.root_path.is_empty() {
            "."
        } else {
            pkg.root_path.as_str()
        };
        outln!(
            "  - [{}] {} ({}) at {} [{}]",
            pkg.id.0,
            pkg.name,
            pkg.ecosystem.as_str(),
            root_display,
            pkg.manifest_rel
        );
    }
}

fn print_why_ignored_report(report: &WhyIgnoredReport) {
    let p = &report.provenance;
    outln!("repo_root: {}", report.repo_root);
    outln!("path: {}", report.path);
    outln!(
        "result: {}",
        if p.ignored {
            "IGNORED"
        } else if p.negated {
            "INCLUDED (negated by `!` rule)"
        } else if !report.exists {
            "NOT FOUND (path does not exist on disk; would be INCLUDED if created)"
        } else {
            "INCLUDED"
        }
    );
    if let Some(layer) = p.layer {
        outln!("layer: {} ({})", layer as u8, format_layer(layer));
    }
    if let Some(src) = &p.source_file {
        outln!("source_file: {src}");
    }
    if let Some(line) = p.line_no {
        outln!("line_no: {line}");
    }
    if let Some(pat) = &p.pattern {
        outln!("pattern: {pat}");
    }
    outln!("negated: {}", p.negated);
    outln!("ignore_fingerprint: {}", report.ignore_fingerprint);
    outln!("active_sources ({}):", report.active_sources.len());
    for src in &report.active_sources {
        let fallback_tag = if src.legacy_fallback {
            " [legacy-ro-fallback]"
        } else {
            ""
        };
        outln!(
            "  - L{} ({}): {}{}",
            src.layer as u8,
            format_layer(src.layer),
            src.source_file,
            fallback_tag
        );
    }
}

fn print_status_report(report: &StatusReport, mode: FreshnessMode) {
    outln!("repo_root: {}", report.repo_root);
    outln!("checkout: {}", format_checkout_kind(&report.checkout));
    outln!("repo_fingerprint: {}", report.repo_fingerprint);
    let freshness_label = match mode {
        FreshnessMode::Fresh => "fresh",
        FreshnessMode::Synced => "synced",
        FreshnessMode::ReadOnly => "read_only",
        FreshnessMode::Stale => "stale",
        FreshnessMode::Remote => "remote",
        FreshnessMode::NotSynced => {
            if matches!(report.index, IndexState::NotIndexed) {
                "not_indexed"
            } else {
                "not_synced (unsynced workspace changes; run 'pano sync')"
            }
        }
    };
    outln!("freshness: {freshness_label}");
    outln!(
        "head_oid: {}",
        report.head_oid.as_deref().unwrap_or("<none>")
    );
    outln!(
        "binary_version: {} (db_schema={}, cg_format={}, extractor_abi={}, cli_json={}, mcp_schema={})",
        report.binary_version.binary_semver,
        report.binary_version.db_schema_ver,
        report.binary_version.cg_format_ver,
        report.binary_version.extractor_abi_ver,
        report.binary_version.cli_json_ver,
        report.binary_version.mcp_schema_ver,
    );

    match &report.index {
        IndexState::Panograph(pano) => {
            match &report.checkout {
                GitCheckout::LinkedWorktree { main_root, .. } if report.worktree_overlay => {
                    let display_base = pano
                        .umbrella_root
                        .as_deref()
                        .map(Path::new)
                        .unwrap_or(main_root.as_path());
                    outln!(
                        "index: panograph (worktree overlay on {}/.panograph/)",
                        display_base.display()
                    );
                    match &pano.worktree_manifest {
                        Some(wt) => outln!(
                            "worktree_overlay: base_epoch={} overlay_seq={} overlay_cg={}",
                            wt.base_epoch,
                            wt.overlay_seq,
                            if pano.overlay_present { "present" } else { "absent" }
                        ),
                        None => outln!("worktree_overlay: none yet (the first query creates it)"),
                    }
                }
                _ => outln!("index: panograph (.panograph/)"),
            }
            outln!(
                "manifest: epoch={} nonce={} delta_seq={} base_commit={}",
                pano.manifest.epoch,
                pano.manifest.nonce,
                pano.manifest.delta_seq,
                pano.manifest.base_commit_oid
            );
            outln!(
                "upgrade_class: {} ({})",
                pano.upgrade_class.class_number(),
                format_upgrade_class(&pano.upgrade_class)
            );
            if let Some(stats) = &pano.graph_stats {
                outln!(
                    "graph_cg: {} (nodes={}, edges={}, files={}, pkgs={}, bytes={}, format_ver={}, portable={})",
                    stats.path,
                    stats.node_count,
                    stats.edge_count,
                    stats.file_count,
                    stats.pkg_count,
                    stats.file_len,
                    stats.format_ver,
                    stats.is_portable
                );
            }
            if let Some(delta) = &pano.delta_stats {
                outln!(
                    "delta: seq {} ({} added, {} tombstoned)",
                    delta.seq,
                    delta.added,
                    delta.tombstoned
                );
            }
            if let Some(err) = &pano.graph_error {
                outln!("graph_error: {err}");
            }
            if !pano.nested_repos.is_empty() {
                let sample: Vec<&str> = pano
                    .nested_repos
                    .iter()
                    .take(8)
                    .map(|r| r.prefix.as_str())
                    .collect();
                let suffix = if pano.nested_repos.len() > 8 { ", ..." } else { "" };
                outln!(
                    "umbrella: {} nested repo(s) ({}{})",
                    pano.nested_repos.len(),
                    sample.join(", "),
                    suffix
                );
            }
            if let Some(ref umb) = pano.umbrella_root {
                outln!("umbrella_root: {umb}");
            }
            if let Some(ref pfx) = pano.active_repo_prefix {
                outln!("active_repo_prefix: {pfx} (default queries all repos; pass --in-repo . to narrow)");
            }
            if let Some(mode) = &pano.db_open_mode {
                outln!("panograph_db: present (mode={mode})");
            }
            if let Some(matches) = pano.ignore_fingerprint_matches_db {
                outln!("ignore_fingerprint_matches_db: {matches}");
            }
        }
        IndexState::LegacyCodegraph(legacy) => {
            outln!("index: legacy_codegraph (.codegraph/codegraph.db, strictly read-only)");
            outln!(
                "legacy_v18: schema_version={} files={} nodes={} edges={} open_mode={}",
                legacy.schema_version,
                legacy.file_count,
                legacy.node_count,
                legacy.edge_count,
                legacy.open_mode
            );
            outln!("WARN: {}", legacy.hint);
        }
        IndexState::NotIndexed => {
            outln!("index: not_indexed (ask the user before running `pano init` / `pano index` to initialize `.panograph/`)");
        }
    }

    outln!("ignore_fingerprint: {}", report.ignore_fingerprint);
    outln!("active_ignore_sources: {}", report.active_ignore_sources.len());
    for src in &report.active_ignore_sources {
        let fallback_tag = if src.legacy_fallback {
            " [legacy-ro-fallback]"
        } else {
            ""
        };
        outln!(
            "  - L{} ({}): {}{}",
            src.layer as u8,
            format_layer(src.layer),
            src.source_file,
            fallback_tag
        );
    }

    let cfg = &report.effective_config;
    outln!(
        "daemon: mode={} idle_ttl_secs={} max_repos={} opt_out={}",
        format_daemon_mode(cfg.daemon.mode),
        cfg.daemon.idle_ttl_secs,
        cfg.daemon.max_repos,
        cfg.daemon_opt_out_reason
            .map(format_opt_out)
            .unwrap_or("none")
    );
    outln!(
        "mcp: transport={} sse_listen={}",
        format_mcp_transport(cfg.mcp.transport),
        cfg.mcp.sse_listen
    );
    outln!(
        "remote: mode={} url={}",
        format_remote_mode(cfg.remote.mode),
        cfg.remote.url.as_deref().unwrap_or("<none>")
    );
}

fn print_migrate_report(repo_root: &Path, report: &MigrateReport, check: bool, dry_run: bool) {
    outln!("repo_root: {}", repo_root.display());
    match report {
        MigrateReport::UpToDate => {
            outln!("status: up_to_date");
            outln!("No migrations required.");
        }
        MigrateReport::Pending { plan } => {
            let mode = if check { "check" } else if dry_run { "dry-run" } else { "pending" };
            outln!("status: pending ({mode})");
            outln!(
                "upgrade_class: {} ({})",
                plan.upgrade_class.class_number(),
                format_upgrade_class(&plan.upgrade_class)
            );
            print_migration_actions(&plan.actions);
            if !plan.touched_files.is_empty() {
                outln!("touched_files:");
                for f in &plan.touched_files {
                    outln!("  - {f}");
                }
            }
        }
        MigrateReport::Migrated {
            plan,
            backups,
            migrated_files,
            migrated_nodes,
            migrated_edges,
            pruned_legacy,
        } => {
            outln!("status: migrated");
            outln!(
                "upgrade_class: {} ({})",
                plan.upgrade_class.class_number(),
                format_upgrade_class(&plan.upgrade_class)
            );
            outln!(
                "migrated: files={migrated_files} nodes={migrated_nodes} edges={migrated_edges} pruned_legacy={pruned_legacy}"
            );
            print_migration_actions(&plan.actions);
            if !backups.is_empty() {
                outln!("backups:");
                for b in backups {
                    outln!("  - {b}");
                }
            }
        }
        MigrateReport::UnsupportedNewer {
            required_min_ver,
            current_ver,
            upgrade_cmd,
        } => {
            eprintln!(
                "status: unsupported_newer (requires pano >= {required_min_ver}, current {current_ver})"
            );
            eprintln!("upgrade: {upgrade_cmd}");
        }
    }
}

fn print_migration_actions(actions: &[MigrationAction]) {
    outln!("actions ({}):", actions.len());
    for action in actions {
        match action {
            MigrationAction::BackupFile { src } => outln!("  - backup {src} -> {src}.bak.<ts>"),
            MigrationAction::MigrateSqlite {
                step_id,
                from_ver,
                to_ver,
                description,
            } => outln!("  - migrate_sqlite {step_id} (v{from_ver} -> v{to_ver}): {description}"),
            MigrationAction::RecompileMmap { from_ver, to_ver } => {
                outln!("  - recompile_mmap graph.cg (v{from_ver} -> v{to_ver})")
            }
            MigrationAction::ShadowRebuild { reason, target_dir } => {
                outln!("  - shadow_rebuild {target_dir} ({reason})")
            }
            MigrationAction::MigrateToml {
                path,
                from_ver,
                to_ver,
            } => outln!("  - migrate_toml {path} (v{from_ver} -> v{to_ver})"),
            MigrationAction::MigrateLegacyCodegraph { prune_legacy } => {
                outln!("  - migrate_legacy_codegraph (.codegraph -> .panograph, prune_legacy={prune_legacy})")
            }
            MigrationAction::FlipManifest => {
                outln!("  - flip_manifest (.panograph/current.manifest)")
            }
        }
    }
}

fn print_config_report(loaded: &LoadedConfig) {
    let cfg = &loaded.effective;
    outln!("schema_version = {}", loaded.schema_version);
    outln!(
        "# user_config = {}",
        loaded.user_config_path.as_deref().unwrap_or("<default>")
    );
    outln!(
        "# project_config = {}",
        loaded.project_config_path.as_deref().unwrap_or("<none>")
    );
    outln!(
        "# local_config = {}",
        loaded.local_config_path.as_deref().unwrap_or("<none>")
    );
    outln!();
    outln!("[index]");
    outln!("toml = \"{}\"", cfg.index.toml.as_str());
    outln!();
    outln!("[daemon]");
    outln!("mode = \"{}\"", format_daemon_mode(cfg.daemon.mode));
    outln!("idle_ttl_secs = {}", cfg.daemon.idle_ttl_secs);
    outln!("max_repos = {}", cfg.daemon.max_repos);
    if let Some(reason) = cfg.daemon_opt_out_reason {
        outln!("opt_out_reason = \"{}\"", format_opt_out(reason));
    }
    outln!();
    outln!("[ignore]");
    outln!("respect_gitignore = {}", cfg.ignore.respect_gitignore);
    outln!("global_file = \"{}\"", cfg.ignore.global_file);
    outln!("project_file = \"{}\"", cfg.ignore.project_file);
    if !cfg.ignore.excludes.is_empty() {
        outln!("excludes = {:?}", cfg.ignore.excludes);
    }
    outln!("no_ignore = {}", cfg.no_ignore);
    if !cfg.cli_ignore_files.is_empty() {
        outln!("cli_ignore_files = {:?}", cfg.cli_ignore_files);
    }
    if !cfg.cli_excludes.is_empty() {
        outln!("cli_excludes = {:?}", cfg.cli_excludes);
    }
    outln!();
    outln!("[mcp]");
    outln!("transport = \"{}\"", format_mcp_transport(cfg.mcp.transport));
    outln!("sse_listen = \"{}\"", cfg.mcp.sse_listen);
    outln!();
    outln!("[remote]");
    outln!("mode = \"{}\"", format_remote_mode(cfg.remote.mode));
    if let Some(url) = &cfg.remote.url {
        outln!("url = \"{url}\"");
    }
    if let Some(token_env) = &cfg.remote.token_env {
        outln!("token_env = \"{token_env}\"");
    }
}

fn format_checkout_kind(checkout: &GitCheckout) -> &'static str {
    match checkout {
        GitCheckout::MainCheckout { .. } => "main_checkout",
        GitCheckout::LinkedWorktree { .. } => "linked_worktree",
        GitCheckout::BareWorktree { .. } => "bare_worktree",
        GitCheckout::Submodule { .. } => "submodule",
        GitCheckout::NotGitRepo { .. } => "not_git_repo",
    }
}

fn format_layer(layer: IgnoreLayer) -> &'static str {
    match layer {
        IgnoreLayer::SafetyDefaults => "safety_defaults",
        IgnoreLayer::GitIgnore => "git_ignore",
        IgnoreLayer::GlobalIgnore => "global_ignore",
        IgnoreLayer::ProjectIgnore => "project_ignore",
        IgnoreLayer::CliOverride => "cli_override",
    }
}

fn format_upgrade_class(class: &UpgradeClass) -> String {
    match class {
        UpgradeClass::UpToDate => "up_to_date".to_string(),
        UpgradeClass::MmapRecompileOnly => "mmap_recompile_only".to_string(),
        UpgradeClass::AdditiveSqlite => "additive_sqlite".to_string(),
        UpgradeClass::BreakingShadowRebuild => "breaking_shadow_rebuild".to_string(),
        UpgradeClass::UnsupportedNewerIndex {
            required_min_ver,
            current_ver,
            upgrade_cmd,
        } => format!(
            "unsupported_newer_index (requires >= {required_min_ver}, current {current_ver}; run `{upgrade_cmd}`)"
        ),
    }
}

fn format_daemon_mode(mode: DaemonMode) -> &'static str {
    match mode {
        DaemonMode::Off => "off",
        DaemonMode::Auto => "auto",
        DaemonMode::On => "on",
    }
}

fn format_opt_out(reason: DaemonOptOutReason) -> &'static str {
    match reason {
        DaemonOptOutReason::CliNoDaemon => "cli_no_daemon",
        DaemonOptOutReason::EnvPanoDaemonOff => "env_pano_daemon_off",
        DaemonOptOutReason::UserGlobalOff => "user_global_off",
    }
}

fn format_mcp_transport(transport: McpTransport) -> &'static str {
    match transport {
        McpTransport::Stdio => "stdio",
        McpTransport::Sse => "sse",
    }
}

fn format_remote_mode(mode: RemoteMode) -> &'static str {
    match mode {
        RemoteMode::Hybrid => "hybrid",
        RemoteMode::RemoteOnly => "remote-only",
    }
}

fn format_sync_mode(mode: SyncMode) -> &'static str {
    match mode {
        SyncMode::NoOp => "no_op",
        SyncMode::IncrementalDelta => "incremental_delta",
        SyncMode::Compacted => "compacted",
        SyncMode::FullIndexFallback => "full_index_fallback",
    }
}

fn print_self_test_report(report: &SelfTestCliReport) {
    outln!(
        "self_test: {} ({}/{} grammars, cfml_tags={}, graph_cg_roundtrip={} [{} bytes], elapsed={:.2} ms)",
        if report.passed { "PASS" } else { "FAIL" },
        report.grammars_passed,
        report.grammars_total,
        if report.cfml_tags_ok { "ok" } else { "fail" },
        if report.graph_cg_roundtrip_ok { "ok" } else { "fail" },
        report.graph_cg_bytes,
        report.elapsed_ms,
    );
    for item in &report.grammars {
        outln!(
            "  - {:<12} root={:<22} nodes={:<4} error={}",
            item.language, item.root_kind, item.node_count, item.has_error
        );
    }
}

fn print_index_report(report: &IndexCliReport) {
    match report {
        IndexCliReport::Full(full) => {
            let IndexFullCliReport {
                forced,
                repo_root,
                epoch,
                files_indexed,
                files_skipped,
                files_excluded,
                packages_discovered,
                nodes_count,
                edges_count,
                contracts_count,
                contract_links_count,
                unresolved_refs_count,
                panograph_db_bytes,
                graph_cg_bytes,
                portable_bundle,
                nested_repos,
                pruned_worktrees,
                ignored_nested_repos,
                elapsed_ms,
                ..
            } = full.as_ref();
            outln!("repo_root: {repo_root}");
            outln!("mode: full (epoch={epoch}, forced={forced})");
            outln!(
                "indexed: files={files_indexed} skipped={files_skipped} excluded={files_excluded} packages={packages_discovered}"
            );
            if !nested_repos.is_empty() || *pruned_worktrees > 0 {
                outln!(
                    "umbrella: nested_repos={} pruned_worktrees={pruned_worktrees}",
                    nested_repos.len()
                );
            }
            if !ignored_nested_repos.is_empty() {
                let sample: Vec<&str> = ignored_nested_repos
                    .iter()
                    .take(6)
                    .map(String::as_str)
                    .collect();
                let more = if ignored_nested_repos.len() > 6 { ", ..." } else { "" };
                outln!(
                    "hint: {} nested git repo(s) excluded by ignore rules ({}{}); re-include with `!<dir>/` in .panographignore",
                    ignored_nested_repos.len(),
                    sample.join(", "),
                    more
                );
            }
            outln!(
                "graph: nodes={nodes_count} edges={edges_count} contracts={contracts_count} contract_links={contract_links_count} unresolved_refs={unresolved_refs_count}"
            );
            outln!(
                "storage: panograph.db={panograph_db_bytes} bytes, graph.{epoch}.cg={graph_cg_bytes} bytes"
            );
            if let Some(bundle) = portable_bundle {
                outln!(
                    "portable_bundle: {} ({} bytes, graph={})",
                    bundle.path.display(),
                    bundle.compressed_bytes,
                    bundle.graph_filename
                );
            }
            outln!("elapsed_ms: {elapsed_ms}");
        }
        IndexCliReport::WorktreeOverlay {
            worktree_root,
            main_root,
            base_epoch,
            overlay_seq,
            changed_files,
            deleted_files,
            overlay_nodes,
            overlay_edges,
            tombstoned_nodes,
            pinned_base_bytes,
            overlay_cg_bytes,
            elapsed_ms,
            ..
        } => {
            outln!("worktree_root: {worktree_root}");
            outln!("main_root: {main_root}");
            outln!("mode: worktree_overlay (base_epoch={base_epoch}, overlay_seq={overlay_seq})");
            outln!(
                "overlay: changed_files={changed_files} deleted_files={deleted_files} nodes={overlay_nodes} edges={overlay_edges} tombstoned={tombstoned_nodes}"
            );
            outln!(
                "storage: overlay.cg={overlay_cg_bytes} bytes, pinned_base={pinned_base_bytes} bytes"
            );
            outln!("elapsed_ms: {elapsed_ms}");
        }
    }
}

fn print_sync_report(repo_root: &Path, report: &SyncCliReport) {
    outln!("repo_root: {}", repo_root.display());
    match report {
        SyncCliReport::Project {
            mode,
            epoch,
            delta_seq,
            dirty_files_synced,
            added_files,
            modified_files,
            deleted_files,
            early_cutoff_files,
            re_resolved_files,
            ignore_fingerprint_changed,
            delta_bytes,
            gc_removed_count,
            elapsed_ms,
            ..
        } => {
            outln!(
                "mode: {} (epoch={epoch}, delta_seq={delta_seq})",
                format_sync_mode(*mode)
            );
            outln!(
                "dirty: total={dirty_files_synced} added={added_files} modified={modified_files} deleted={deleted_files} early_cutoff={early_cutoff_files} re_resolved={re_resolved_files}"
            );
            outln!(
                "delta_cg: {delta_bytes} bytes (ignore_fingerprint_changed={ignore_fingerprint_changed}, gc_removed={gc_removed_count})"
            );
            outln!("elapsed_ms: {elapsed_ms}");
        }
        SyncCliReport::WorktreeOverlay {
            main_root,
            base_epoch,
            overlay_seq,
            dirty_files_synced,
            changed_files,
            deleted_files,
            overlay_nodes,
            overlay_edges,
            tombstoned_nodes,
            overlay_cg_bytes,
            elapsed_ms,
            ..
        } => {
            outln!("main_root: {main_root}");
            outln!("mode: worktree_overlay (base_epoch={base_epoch}, overlay_seq={overlay_seq})");
            outln!(
                "dirty: total={dirty_files_synced} changed={changed_files} deleted={deleted_files} nodes={overlay_nodes} edges={overlay_edges} tombstoned={tombstoned_nodes}"
            );
            outln!("overlay_cg: {overlay_cg_bytes} bytes");
            outln!("elapsed_ms: {elapsed_ms}");
        }
    }
}
