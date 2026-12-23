use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, CommandFactory, Parser, Subcommand};
use pano_core::{
    CliOverrides, DaemonMode, DaemonOptOutReason, Freshness, FreshnessMode, McpTransport,
    MigrationAction, MigrationPlan, PanoEnvelope, RemoteMode, UpgradeClass, VersionEnvelope,
};
use pano_query::{
    CliIgnoreOptions, IndexState, LoadedConfig, StatusReport, WhyIgnoredReport, WorktreeReport,
    load_effective_config, load_env_overrides, status_report, why_ignored_report, worktree_report,
};
use pano_storage::{MigrateOptions, MigrateOutcome, MigrationRunner};
use pano_workspace::{GitCheckout, IgnoreLayer, discover_repo};
use serde::Serialize;

/// Panograph (`pano`) — local-first, single-binary Rust code intelligence CLI.
#[derive(Debug, Parser)]
#[command(
    name = "pano",
    disable_version_flag = true,
    about = "Local-first single-binary Rust code intelligence CLI",
    long_about = "Panograph (pano) — local-first code intelligence CLI, TUI, and MCP server.\n\nPhase 0 implements sync diagnostics, version-lock checks, ignore provenance, configuration resolution, and unified migrations with zero tokio in the sync CLI path."
)]
struct Cli {
    /// Print binary semver and structured VersionEnvelope.
    #[arg(short = 'V', long = "version", global = true)]
    version: bool,

    /// Repository or working directory path (defaults to current working directory).
    #[arg(short = 'C', long = "repo", value_name = "PATH", global = true)]
    repo: Option<PathBuf>,

    /// Emit strict `pano.v1` JSON output envelope.
    #[arg(long = "json", global = true)]
    json: bool,

    /// Hard opt-out forcing daemon.mode = "off" (overrides project config and PANO_DAEMON).
    #[arg(long = "no-daemon", global = true)]
    no_daemon: bool,

    /// Additional Layer-5 ignore file(s) applied for this invocation.
    #[arg(long = "ignore-file", value_name = "PATH", global = true)]
    ignore_file: Vec<String>,

    /// Additional Layer-5 exclude glob pattern(s) applied for this invocation.
    #[arg(long = "exclude", value_name = "GLOB", global = true)]
    exclude: Vec<String>,

    /// Bypass Layers 1b-4 ignore files (immutable metadata dirs .git/.panograph/.codegraph stay excluded).
    #[arg(long = "no-ignore", global = true)]
    no_ignore: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print binary semver and VersionEnvelope metadata.
    Version,

    /// Run read-only repository, worktree, ignore-stack, and index diagnostics.
    Check(CheckArgs),

    /// Upgrade `.codegraph/` (`v18`) or older `.panograph/` schemas idempotently.
    Migrate(MigrateArgs),

    /// Inspect resolved Panograph configuration (`schema_version = 1`).
    Config(ConfigArgs),

    /// [Phase 1] Search symbols, references, and call flows via Selector Algebra.
    Find(StubArgs),

    /// [Phase 1] Compute transitive blast radius and caller/callee impact.
    Blast(StubArgs),

    /// [Phase 1] Inspect repository architecture and monorepo package graph.
    Map(StubArgs),

    /// [Phase 1] Render pure-Rust Sugiyama compound port-graph visualizations.
    Viz(StubArgs),

    /// [Phase 1] Launch the 6-view synchronous interactive terminal UI.
    Tui(StubArgs),

    /// [Phase 1] Configure agent harnesses and starter ignore files.
    Setup(StubArgs),

    /// [Phase 1] Parse source files and build or incrementally update `.panograph/`.
    Index(StubArgs),

    /// [Phase 2] Start the dual-transport stdio / Streamable HTTP+SSE MCP server.
    Mcp(StubArgs),

    /// [Phase 2] Manage the opt-in background pre-warmer daemon.
    Daemon(StubArgs),

    /// [Phase 2] Publish portable commit-keyed snapshots to remote storage or CI.
    Publish(StubArgs),
}

#[derive(Debug, Args)]
struct CheckArgs {
    /// Detect git checkout/worktree/submodule/bare layout, repo fingerprint, and packages.
    #[arg(long, conflicts_with_all = ["why_ignored", "status"])]
    worktree: bool,

    /// Explain exact 5-layer ignore provenance for a target path.
    #[arg(long = "why-ignored", value_name = "PATH", conflicts_with_all = ["worktree", "status"])]
    why_ignored: Option<PathBuf>,

    /// Inspect `.panograph/` D1 status or legacy `.codegraph/` (`v18` RO) detection (default).
    #[arg(long, conflicts_with_all = ["worktree", "why_ignored"])]
    status: bool,
}

#[derive(Debug, Args)]
struct MigrateArgs {
    /// Inspect only: report whether migrations are pending without writing to disk.
    #[arg(long)]
    check: bool,

    /// Print the exact ordered migration plan with zero disk writes.
    #[arg(long)]
    dry_run: bool,

    /// Remove legacy `.codegraph/` only after verifying migrated `.panograph/` integrity.
    #[arg(long)]
    prune_legacy: bool,
}

#[derive(Debug, Args)]
struct ConfigArgs {
    #[command(subcommand)]
    command: ConfigCommand,
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Show resolved EffectiveConfig across user, project, env, and CLI layers.
    Show,
}

#[derive(Debug, Args)]
struct StubArgs {
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, hide = true)]
    _args: Vec<String>,
}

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
struct StubNotice {
    command: String,
    target_phase: String,
    message: String,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    if cli.version {
        return run_version(&cli);
    }

    match &cli.command {
        None => {
            let mut cmd = Cli::command();
            let _ = cmd.print_help();
            println!();
            ExitCode::SUCCESS
        }
        Some(Command::Version) => run_version(&cli),
        Some(Command::Check(args)) => match run_check(&cli, args) {
            Ok(code) => code,
            Err(err) => fail(&cli, "check", &err),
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
        Some(Command::Find(_)) => run_stub(
            &cli,
            "find",
            "Phase 1",
            "symbol/selector search & graph query",
        ),
        Some(Command::Blast(_)) => run_stub(
            &cli,
            "blast",
            "Phase 1",
            "blast radius & caller/callee impact analysis",
        ),
        Some(Command::Map(_)) => run_stub(
            &cli,
            "map",
            "Phase 1",
            "repository & monorepo package graph map",
        ),
        Some(Command::Viz(_)) => run_stub(
            &cli,
            "viz",
            "Phase 1",
            "pure-Rust Sugiyama graph visualization",
        ),
        Some(Command::Tui(_)) => run_stub(
            &cli,
            "tui",
            "Phase 1",
            "6-view synchronous interactive terminal UI",
        ),
        Some(Command::Setup(_)) => run_stub(
            &cli,
            "setup",
            "Phase 1",
            "agent harness installation & starter ignore setup",
        ),
        Some(Command::Index(_)) => run_stub(
            &cli,
            "index",
            "Phase 1",
            "AST extraction, contract resolution & D1 index build",
        ),
        Some(Command::Mcp(_)) => run_stub(
            &cli,
            "mcp",
            "Phase 2",
            "dual-transport stdio/SSE MCP server & /v1/* HTTP routes",
        ),
        Some(Command::Daemon(_)) => run_stub(
            &cli,
            "daemon",
            "Phase 2",
            "opt-in background pre-warmer daemon",
        ),
        Some(Command::Publish(_)) => run_stub(
            &cli,
            "publish",
            "Phase 2",
            "portable commit-keyed snapshot publishing",
        ),
    }
}

fn resolve_cwd(cli: &Cli) -> Result<PathBuf, String> {
    match &cli.repo {
        Some(path) => Ok(path.clone()),
        None => env::current_dir().map_err(|e| format!("failed to read current directory: {e}")),
    }
}

fn build_cli_overrides(cli: &Cli) -> CliOverrides {
    CliOverrides {
        no_daemon: cli.no_daemon,
        daemon_mode: None,
        mcp_transport: None,
        mcp_sse_listen: None,
        remote_url: None,
        remote_mode: None,
        ignore_files: cli.ignore_file.clone(),
        excludes: cli.exclude.clone(),
        no_ignore: cli.no_ignore,
    }
}

fn run_version(cli: &Cli) -> ExitCode {
    let env_ver = VersionEnvelope::current();
    if cli.json {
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
        println!(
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
        ExitCode::SUCCESS
    }
}

fn run_check(cli: &Cli, args: &CheckArgs) -> Result<ExitCode, String> {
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
    if cli.json {
        let mode = if report.read_only || report.legacy_compat {
            FreshnessMode::ReadOnly
        } else {
            FreshnessMode::Fresh
        };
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
        if let IndexState::LegacyCodegraph(ref legacy) = envelope.data.index {
            let hint = legacy.hint.clone();
            envelope = envelope.with_warning(hint);
        }
        return Ok(emit_json(&envelope));
    }

    print_status_report(&report);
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

fn run_stub(cli: &Cli, name: &str, phase: &str, description: &str) -> ExitCode {
    let message = format!(
        "`pano {name}` is scheduled for {phase} ({description}) and is not implemented in Phase 0 yet. Run `pano --help` to see available Phase 0 commands."
    );
    if cli.json {
        let notice = StubNotice {
            command: name.to_string(),
            target_phase: phase.to_string(),
            message,
        };
        let envelope = PanoEnvelope::new(
            name,
            None,
            cli.repo
                .as_deref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            0,
            Freshness::default(),
            notice,
        );
        let _ = emit_json(&envelope);
    } else {
        eprintln!("{message}");
    }
    ExitCode::from(2)
}

fn fail(cli: &Cli, command: &str, err: &str) -> ExitCode {
    if cli.json {
        let envelope = PanoEnvelope::new(
            command,
            None,
            cli.repo
                .as_deref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            0,
            Freshness::default(),
            serde_json::json!({ "error": err }),
        );
        let _ = emit_json(&envelope);
    } else {
        eprintln!("error: {err}");
    }
    ExitCode::from(1)
}

fn emit_json<T: Serialize>(envelope: &PanoEnvelope<T>) -> ExitCode {
    match envelope.to_json_pretty() {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: failed to serialize JSON envelope: {err}");
            ExitCode::from(1)
        }
    }
}

fn print_worktree_report(report: &WorktreeReport) {
    println!("repo_root: {}", report.repo_root);
    match &report.checkout {
        GitCheckout::MainCheckout { git_dir, .. } => {
            println!("checkout: main_checkout");
            println!("git_dir: {}", git_dir.display());
        }
        GitCheckout::LinkedWorktree {
            main_root,
            git_dir,
            common_dir,
            worktree_name,
            ..
        } => {
            println!("checkout: linked_worktree ({worktree_name})");
            println!("main_root: {}", main_root.display());
            println!("git_dir: {}", git_dir.display());
            println!("common_dir: {}", common_dir.display());
        }
        GitCheckout::BareWorktree {
            git_dir,
            common_dir,
            worktree_name,
            ..
        } => {
            println!("checkout: bare_worktree ({worktree_name})");
            println!("git_dir: {}", git_dir.display());
            println!("common_dir: {}", common_dir.display());
        }
        GitCheckout::Submodule { git_dir, .. } => {
            println!("checkout: submodule");
            println!("git_dir: {}", git_dir.display());
        }
        GitCheckout::NotGitRepo { .. } => {
            println!("checkout: not_git_repo");
        }
    }
    println!("repo_fingerprint: {}", report.repo_fingerprint);
    println!(
        "head_oid: {}",
        report.head_oid.as_deref().unwrap_or("<none>")
    );
    println!(
        "timing_us: git={} total={}",
        report.git_detection_us, report.total_us
    );
    println!("packages ({}):", report.packages.len());
    for pkg in &report.packages {
        let root_display = if pkg.root_path.is_empty() {
            "."
        } else {
            pkg.root_path.as_str()
        };
        println!(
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
    println!("repo_root: {}", report.repo_root);
    println!("path: {}", report.path);
    println!(
        "result: {}",
        if p.ignored {
            "IGNORED"
        } else if p.negated {
            "INCLUDED (negated by `!` rule)"
        } else {
            "INCLUDED"
        }
    );
    if let Some(layer) = p.layer {
        println!("layer: {} ({})", layer as u8, format_layer(layer));
    }
    if let Some(src) = &p.source_file {
        println!("source_file: {src}");
    }
    if let Some(line) = p.line_no {
        println!("line_no: {line}");
    }
    if let Some(pat) = &p.pattern {
        println!("pattern: {pat}");
    }
    println!("negated: {}", p.negated);
    println!("ignore_fingerprint: {}", report.ignore_fingerprint);
    println!("active_sources ({}):", report.active_sources.len());
    for src in &report.active_sources {
        let fallback_tag = if src.legacy_fallback {
            " [legacy-ro-fallback]"
        } else {
            ""
        };
        println!(
            "  - L{} ({}): {}{}",
            src.layer as u8,
            format_layer(src.layer),
            src.source_file,
            fallback_tag
        );
    }
}

fn print_status_report(report: &StatusReport) {
    println!("repo_root: {}", report.repo_root);
    println!("checkout: {}", format_checkout_kind(&report.checkout));
    println!("repo_fingerprint: {}", report.repo_fingerprint);
    println!(
        "head_oid: {}",
        report.head_oid.as_deref().unwrap_or("<none>")
    );
    println!(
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
            println!("index: panograph (.panograph/)");
            println!(
                "manifest: epoch={} nonce={} delta_seq={} base_commit={}",
                pano.manifest.epoch,
                pano.manifest.nonce,
                pano.manifest.delta_seq,
                pano.manifest.base_commit_oid
            );
            println!(
                "upgrade_class: {} ({})",
                pano.upgrade_class.class_number(),
                format_upgrade_class(&pano.upgrade_class)
            );
            if let Some(stats) = &pano.graph_stats {
                println!(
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
            if let Some(err) = &pano.graph_error {
                println!("graph_error: {err}");
            }
            if let Some(mode) = &pano.db_open_mode {
                println!("panograph_db: present (mode={mode})");
            }
            if let Some(matches) = pano.ignore_fingerprint_matches_db {
                println!("ignore_fingerprint_matches_db: {matches}");
            }
        }
        IndexState::LegacyCodegraph(legacy) => {
            println!("index: legacy_codegraph (.codegraph/codegraph.db, strictly read-only)");
            println!(
                "legacy_v18: schema_version={} files={} nodes={} edges={} open_mode={}",
                legacy.schema_version,
                legacy.file_count,
                legacy.node_count,
                legacy.edge_count,
                legacy.open_mode
            );
            println!("hint: {}", legacy.hint);
        }
        IndexState::NotIndexed => {
            println!("index: not_indexed");
        }
    }

    println!("ignore_fingerprint: {}", report.ignore_fingerprint);
    println!("active_ignore_sources: {}", report.active_ignore_sources.len());
    for src in &report.active_ignore_sources {
        let fallback_tag = if src.legacy_fallback {
            " [legacy-ro-fallback]"
        } else {
            ""
        };
        println!(
            "  - L{} ({}): {}{}",
            src.layer as u8,
            format_layer(src.layer),
            src.source_file,
            fallback_tag
        );
    }

    let cfg = &report.effective_config;
    println!(
        "daemon: mode={} idle_ttl_secs={} max_repos={} opt_out={}",
        format_daemon_mode(cfg.daemon.mode),
        cfg.daemon.idle_ttl_secs,
        cfg.daemon.max_repos,
        cfg.daemon_opt_out_reason
            .map(format_opt_out)
            .unwrap_or("none")
    );
    println!(
        "mcp: transport={} sse_listen={}",
        format_mcp_transport(cfg.mcp.transport),
        cfg.mcp.sse_listen
    );
    println!(
        "remote: mode={} url={}",
        format_remote_mode(cfg.remote.mode),
        cfg.remote.url.as_deref().unwrap_or("<none>")
    );
}

fn print_migrate_report(repo_root: &Path, report: &MigrateReport, check: bool, dry_run: bool) {
    println!("repo_root: {}", repo_root.display());
    match report {
        MigrateReport::UpToDate => {
            println!("status: up_to_date");
            println!("No migrations required.");
        }
        MigrateReport::Pending { plan } => {
            let mode = if check { "check" } else if dry_run { "dry-run" } else { "pending" };
            println!("status: pending ({mode})");
            println!(
                "upgrade_class: {} ({})",
                plan.upgrade_class.class_number(),
                format_upgrade_class(&plan.upgrade_class)
            );
            print_migration_actions(&plan.actions);
            if !plan.touched_files.is_empty() {
                println!("touched_files:");
                for f in &plan.touched_files {
                    println!("  - {f}");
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
            println!("status: migrated");
            println!(
                "upgrade_class: {} ({})",
                plan.upgrade_class.class_number(),
                format_upgrade_class(&plan.upgrade_class)
            );
            println!(
                "migrated: files={migrated_files} nodes={migrated_nodes} edges={migrated_edges} pruned_legacy={pruned_legacy}"
            );
            print_migration_actions(&plan.actions);
            if !backups.is_empty() {
                println!("backups:");
                for b in backups {
                    println!("  - {b}");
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
    println!("actions ({}):", actions.len());
    for action in actions {
        match action {
            MigrationAction::BackupFile { src } => println!("  - backup {src} -> {src}.bak.<ts>"),
            MigrationAction::MigrateSqlite {
                step_id,
                from_ver,
                to_ver,
                description,
            } => println!("  - migrate_sqlite {step_id} (v{from_ver} -> v{to_ver}): {description}"),
            MigrationAction::RecompileMmap { from_ver, to_ver } => {
                println!("  - recompile_mmap graph.cg (v{from_ver} -> v{to_ver})")
            }
            MigrationAction::ShadowRebuild { reason, target_dir } => {
                println!("  - shadow_rebuild {target_dir} ({reason})")
            }
            MigrationAction::MigrateToml {
                path,
                from_ver,
                to_ver,
            } => println!("  - migrate_toml {path} (v{from_ver} -> v{to_ver})"),
            MigrationAction::MigrateLegacyCodegraph { prune_legacy } => {
                println!("  - migrate_legacy_codegraph (.codegraph -> .panograph, prune_legacy={prune_legacy})")
            }
            MigrationAction::FlipManifest => {
                println!("  - flip_manifest (.panograph/current.manifest)")
            }
        }
    }
}

fn print_config_report(loaded: &LoadedConfig) {
    let cfg = &loaded.effective;
    println!("schema_version = {}", loaded.schema_version);
    println!(
        "# user_config = {}",
        loaded.user_config_path.as_deref().unwrap_or("<default>")
    );
    println!(
        "# project_config = {}",
        loaded.project_config_path.as_deref().unwrap_or("<none>")
    );
    println!();
    println!("[daemon]");
    println!("mode = \"{}\"", format_daemon_mode(cfg.daemon.mode));
    println!("idle_ttl_secs = {}", cfg.daemon.idle_ttl_secs);
    println!("max_repos = {}", cfg.daemon.max_repos);
    if let Some(reason) = cfg.daemon_opt_out_reason {
        println!("opt_out_reason = \"{}\"", format_opt_out(reason));
    }
    println!();
    println!("[ignore]");
    println!("respect_gitignore = {}", cfg.ignore.respect_gitignore);
    println!("global_file = \"{}\"", cfg.ignore.global_file);
    println!("project_file = \"{}\"", cfg.ignore.project_file);
    println!("no_ignore = {}", cfg.no_ignore);
    if !cfg.cli_ignore_files.is_empty() {
        println!("cli_ignore_files = {:?}", cfg.cli_ignore_files);
    }
    if !cfg.cli_excludes.is_empty() {
        println!("cli_excludes = {:?}", cfg.cli_excludes);
    }
    println!();
    println!("[mcp]");
    println!("transport = \"{}\"", format_mcp_transport(cfg.mcp.transport));
    println!("sse_listen = \"{}\"", cfg.mcp.sse_listen);
    println!();
    println!("[remote]");
    println!("mode = \"{}\"", format_remote_mode(cfg.remote.mode));
    if let Some(url) = &cfg.remote.url {
        println!("url = \"{url}\"");
    }
    if let Some(token_env) = &cfg.remote.token_env {
        println!("token_env = \"{token_env}\"");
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
