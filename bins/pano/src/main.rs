use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use clap::{Args, CommandFactory, Parser, Subcommand};
use pano_core::{
    CliOverrides, DaemonMode, DaemonOptOutReason, EdgeFlags, EdgeKind, FileId, Freshness,
    FreshnessMode, McpTransport, MigrationAction, MigrationPlan, NodeId, NodeKind, PackageId,
    PanoEnvelope, RemoteMode, UpgradeClass, VersionEnvelope,
};
use pano_grammars::{parse_cfml_tags, self_test_all};
use pano_query::{
    CliIgnoreOptions, IndexState, LoadedConfig, StatusReport, WhyIgnoredReport, WorktreeReport,
    load_effective_config, load_env_overrides, status_report, why_ignored_report, worktree_report,
};
use pano_resolve::{
    IndexOptions, IndexReport, OverlayReport, PortableBundleSummary, ResolutionStats, SyncMode,
    SyncOptions, SyncReport, index_project, sync_project, sync_worktree_overlay,
};
use pano_storage::manifest::CURRENT_MANIFEST_FILE;
use pano_storage::{
    CgSnapshot, CgSnapshotBuilder, ContractPostingInput, CsrEdgeInput, MigrateOptions,
    MigrateOutcome, MigrationRunner, NodeRecord, SnapshotBuildInput,
};
use pano_workspace::{GitCheckout, IgnoreLayer, discover_repo};
use serde::Serialize;

/// Panograph (`pano`) — local-first, single-binary Rust code intelligence CLI.
#[derive(Debug, Parser)]
#[command(
    name = "pano",
    disable_version_flag = true,
    about = "Local-first single-binary Rust code intelligence CLI",
    long_about = "Panograph (pano) — local-first code intelligence CLI, TUI, and MCP server.\n\nSupports full and incremental D1 indexing (`index`, `sync`), 31-language grammar + snapshot self-tests (`check --self-test`), worktree overlays, ignore provenance, configuration resolution, and unified migrations with zero tokio in the sync CLI path."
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

    /// Parse source files and build `.panograph/` (or linked worktree overlay).
    Index(IndexArgs),

    /// Incrementally sync `.panograph/` with the live working tree (or worktree overlay).
    Sync(SyncArgs),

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
    #[arg(long, conflicts_with_all = ["why_ignored", "status", "self_test"])]
    worktree: bool,

    /// Explain exact 5-layer ignore provenance for a target path.
    #[arg(
        long = "why-ignored",
        value_name = "PATH",
        conflicts_with_all = ["worktree", "status", "self_test"]
    )]
    why_ignored: Option<PathBuf>,

    /// Inspect `.panograph/` D1 status or legacy `.codegraph/` (`v18` RO) detection (default).
    #[arg(long, conflicts_with_all = ["worktree", "why_ignored", "self_test"])]
    status: bool,

    /// Verify all 31 tree-sitter grammars (plus CFML tags) and `graph.cg` round-trip.
    #[arg(
        long = "self-test",
        conflicts_with_all = ["worktree", "why_ignored", "status"]
    )]
    self_test: bool,
}

#[derive(Debug, Args)]
struct IndexArgs {
    /// Export a portable commit-keyed `.tar.zst` snapshot bundle after indexing.
    #[arg(long)]
    portable: bool,

    /// Output path for `--portable` `.tar.zst` bundle (defaults to `.panograph/portable.tar.zst`).
    #[arg(long, value_name = "PATH", requires = "portable")]
    out: Option<PathBuf>,

    /// Force a full re-index from scratch (rebuilding `panograph.db` and `graph.cg`).
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
struct SyncArgs {
    /// Force atomic compaction into a new `graph.<epoch+1>.cg` snapshot.
    #[arg(long = "force-compact")]
    force_compact: bool,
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
        Some(Command::Index(args)) => match run_index(&cli, args) {
            Ok(code) => code,
            Err(err) => fail(&cli, "index", &err),
        },
        Some(Command::Sync(args)) => match run_sync(&cli, args) {
            Ok(code) => code,
            Err(err) => fail(&cli, "sync", &err),
        },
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
    if args.self_test {
        return run_self_test(cli);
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
        edges: vec![CsrEdgeInput {
            src: n1,
            dst: n2,
            kind: EdgeKind::Calls,
            flags: EdgeFlags::empty(),
            callsite_line: 2,
        }],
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

    if !args.portable {
        if let GitCheckout::LinkedWorktree { main_root, .. } = &discovery.checkout {
            if main_root
                .join(".panograph")
                .join(CURRENT_MANIFEST_FILE)
                .exists()
            {
                let overlay = sync_worktree_overlay(discovery.root(), main_root, &loaded.effective)
                    .map_err(|e| e.to_string())?;
                return emit_index_overlay(cli, overlay);
            }
        }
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
    let discovery = discover_repo(&cwd).map_err(|e| e.to_string())?;
    let env_overrides = load_env_overrides().map_err(|e| e.to_string())?;
    let cli_overrides = build_cli_overrides(cli);
    let loaded = load_effective_config(Some(discovery.root()), &env_overrides, &cli_overrides)
        .map_err(|e| e.to_string())?;

    if let GitCheckout::LinkedWorktree { main_root, .. } = &discovery.checkout {
        if main_root
            .join(".panograph")
            .join(CURRENT_MANIFEST_FILE)
            .exists()
        {
            let overlay = sync_worktree_overlay(discovery.root(), main_root, &loaded.effective)
                .map_err(|e| e.to_string())?;
            return emit_sync_overlay(cli, overlay);
        }
    }

    let opts = SyncOptions {
        force_compact: args.force_compact,
        extra_deps: Vec::new(),
    };
    let report = sync_project(discovery.root(), &loaded.effective, &opts)
        .map_err(|e| e.to_string())?;
    emit_sync_project(cli, discovery.root(), report)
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

fn format_sync_mode(mode: SyncMode) -> &'static str {
    match mode {
        SyncMode::NoOp => "no_op",
        SyncMode::IncrementalDelta => "incremental_delta",
        SyncMode::Compacted => "compacted",
        SyncMode::FullIndexFallback => "full_index_fallback",
    }
}

fn print_self_test_report(report: &SelfTestCliReport) {
    println!(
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
        println!(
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
                elapsed_ms,
                ..
            } = full.as_ref();
            println!("repo_root: {repo_root}");
            println!("mode: full (epoch={epoch}, forced={forced})");
            println!(
                "indexed: files={files_indexed} skipped={files_skipped} excluded={files_excluded} packages={packages_discovered}"
            );
            println!(
                "graph: nodes={nodes_count} edges={edges_count} contracts={contracts_count} contract_links={contract_links_count} unresolved_refs={unresolved_refs_count}"
            );
            println!(
                "storage: panograph.db={panograph_db_bytes} bytes, graph.{epoch}.cg={graph_cg_bytes} bytes"
            );
            if let Some(bundle) = portable_bundle {
                println!(
                    "portable_bundle: {} ({} bytes, graph={})",
                    bundle.path.display(),
                    bundle.compressed_bytes,
                    bundle.graph_filename
                );
            }
            println!("elapsed_ms: {elapsed_ms}");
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
            println!("worktree_root: {worktree_root}");
            println!("main_root: {main_root}");
            println!("mode: worktree_overlay (base_epoch={base_epoch}, overlay_seq={overlay_seq})");
            println!(
                "overlay: changed_files={changed_files} deleted_files={deleted_files} nodes={overlay_nodes} edges={overlay_edges} tombstoned={tombstoned_nodes}"
            );
            println!(
                "storage: overlay.cg={overlay_cg_bytes} bytes, pinned_base={pinned_base_bytes} bytes"
            );
            println!("elapsed_ms: {elapsed_ms}");
        }
    }
}

fn print_sync_report(repo_root: &Path, report: &SyncCliReport) {
    println!("repo_root: {}", repo_root.display());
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
            println!(
                "mode: {} (epoch={epoch}, delta_seq={delta_seq})",
                format_sync_mode(*mode)
            );
            println!(
                "dirty: total={dirty_files_synced} added={added_files} modified={modified_files} deleted={deleted_files} early_cutoff={early_cutoff_files} re_resolved={re_resolved_files}"
            );
            println!(
                "delta_cg: {delta_bytes} bytes (ignore_fingerprint_changed={ignore_fingerprint_changed}, gc_removed={gc_removed_count})"
            );
            println!("elapsed_ms: {elapsed_ms}");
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
            println!("main_root: {main_root}");
            println!("mode: worktree_overlay (base_epoch={base_epoch}, overlay_seq={overlay_seq})");
            println!(
                "dirty: total={dirty_files_synced} changed={changed_files} deleted={deleted_files} nodes={overlay_nodes} edges={overlay_edges} tombstoned={tombstoned_nodes}"
            );
            println!("overlay_cg: {overlay_cg_bytes} bytes");
            println!("elapsed_ms: {elapsed_ms}");
        }
    }
}
