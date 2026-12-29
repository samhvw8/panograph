//! Implementations of Panograph daily commands (`find`, `blast`, `check` query/hygiene,
//! `map`, `viz`, `tui`, `mcp`, `daemon`).
//!
//! Architectural invariant: ALL sync CLI commands (`find`, `blast`, `check`, `map`, `viz`,
//! `tui`) execute synchronously with ZERO `tokio` runtime instantiation. ONLY `run_mcp` and
//! `run_daemon` (`start`/`stop`/`restart`) invoke `pano_mcp::run_current_thread(...)`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pano_core::{
    ContractKind, EdgeKind, EffectiveConfig, Freshness, FreshnessMode, McpTransport, NodeId,
    PanoEnvelope, RemoteMode,
};
use pano_query::{
    BlastResult, BridgeReport, ChokepointReport, CommunityReport, ContractQuery, ContractStatus,
    ContractsReport, CoverageFormat, DEFAULT_LEIDEN_GAMMA, DeadCodeReport, DeadMode,
    EngineOpenOptions, FindOptions, FlowOptions, ImportCoverageReport, ImportCycle,
    KnapsackOptions, MapResult, OrphanMode, QueryEngine, SeenSession, SimulationReport,
    TestEvidence, TiaReport, TtyStyle, TypeHierarchyResult, UnreachableFilesReport, VirtualEdit,
    WireFormat, analyze_dead_code, detect_bridges, detect_chokepoints, detect_communities,
    find_unreachable_files, import_coverage_into_db, load_effective_config, load_env_overrides,
    pack_find_result, simulate_edit, tia_for_symbols,
};
use pano_query::engine::{NO_PATH_PREFIX, SYNTAX_WARNING_PREFIX};
use pano_query::knapsack::MCP_READ_MAX_LINES;
use pano_resolve::{
    ResolveError, SyncOptions, has_unsynced_changes, sync_project,
    sync_worktree_overlay_prefix_with_options,
};
use pano_storage::manifest::CURRENT_MANIFEST_FILE;
use pano_storage::{StorageError, open_db_rw};
use pano_workspace::{ResolvedIndex, discover_repo, resolve_index_root};
use serde::Serialize;
use serde_json::json;

use crate::cli::{
    BlastArgs, CheckArgs, Cli, CliKeymap, CliMcpTransport, CliTuiTheme, CliVizMode, CliVizTheme,
    DaemonAction, DaemonArgs, FindArgs, FindMode, LineRange, MapArgs, McpArgs, OutputFormat,
    TuiArgs, VizArgs, build_cli_overrides, resolve_cwd, resolve_wire_format, wants_json,
};
use crate::remote::remote_v1_query;
use crate::{emit_json, resolve_remote_token};

// =============================================================================
// Shared Sync + Open Helper (Zero Tokio)
// =============================================================================

struct OpenedRepo {
    repo_root: PathBuf,
    active_repo_prefix: Option<String>,
    engine: QueryEngine,
    freshness: Freshness,
    warnings: Vec<String>,
}

fn cli_repo_filter(cli: &Cli) -> Option<String> {
    if cli.all_repos || cli.in_repo.is_empty() {
        return None;
    }
    let joined: Vec<&str> = cli
        .in_repo
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if joined.is_empty() || joined.iter().any(|s| *s == "*" || s.eq_ignore_ascii_case("all")) {
        None
    } else {
        Some(joined.join(","))
    }
}

const AUTO_SYNC_LOCK_TIMEOUT: Duration = Duration::from_millis(200);

fn open_repo_engine(
    cli: &Cli,
    allow_auto_sync: bool,
) -> Result<(OpenedRepo, EffectiveConfig), String> {
    let cwd = resolve_cwd(cli)?;
    let resolved = resolve_index_root(&cwd).map_err(|e| e.to_string())?;
    let active_repo_prefix = resolved.active_repo_prefix().map(ToString::to_string);
    let open_root = resolved.index_root().to_path_buf();
    let config_root = match &resolved {
        ResolvedIndex::UmbrellaChild { umbrella_root, .. } => umbrella_root.as_path(),
        _ => resolved.discovery().root(),
    };
    let env_overrides = load_env_overrides().map_err(|e| e.to_string())?;
    let cli_overrides = build_cli_overrides(cli);
    let loaded = load_effective_config(Some(config_root), &env_overrides, &cli_overrides)
        .map_err(|e| e.to_string())?;

    let mut sync_ms = 0.0f64;
    let mut dirty_synced: u32 = 0;
    let mut did_auto_sync = false;
    let mut auto_sync_failed = false;
    let mut read_only_err = false;
    let mut warnings: Vec<String> = Vec::new();

fn is_read_only_resolve_err(err: &ResolveError) -> bool {
    match err {
        ResolveError::Storage(StorageError::ReadOnly(_)) => true,
        ResolveError::Io(io_err) | ResolveError::Storage(StorageError::Io(io_err)) => matches!(
            io_err.kind(),
            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
        ),
        ResolveError::Storage(StorageError::Sqlite(rusqlite::Error::SqliteFailure(e, _))) => {
            e.code == rusqlite::ErrorCode::ReadOnly
        }
        _ => {
            let msg = err.to_string().to_ascii_lowercase();
            msg.contains("readonly database")
                || msg.contains("read-only file system")
                || msg.contains("permission denied")
        }
    }
}

    if allow_auto_sync {
        let panograph_manifest = open_root.join(".panograph").join(CURRENT_MANIFEST_FILE);
        match &resolved {
            ResolvedIndex::WorktreeOverlay {
                wt_root,
                base_root,
                base_prefix,
                ..
            } if base_root
                .join(".panograph")
                .join(CURRENT_MANIFEST_FILE)
                .is_file() =>
            {
                let t0 = Instant::now();
                match sync_worktree_overlay_prefix_with_options(
                    wt_root,
                    base_root,
                    base_prefix.as_deref(),
                    &loaded.effective,
                    Some(AUTO_SYNC_LOCK_TIMEOUT),
                ) {
                    Ok(overlay) => {
                        sync_ms = t0.elapsed().as_secs_f64() * 1000.0;
                        dirty_synced = u32::try_from(overlay.changed_files + overlay.deleted_files)
                            .unwrap_or(u32::MAX);
                        did_auto_sync = dirty_synced > 0;
                    }
                    Err(ResolveError::Storage(StorageError::LockHeld { .. })) => {
                        auto_sync_failed = true;
                        warnings.push(
                            "write.lock is held by another pano process; answering from last committed snapshot (not_synced)"
                                .to_string(),
                        );
                    }
                    Err(ref err) if is_read_only_resolve_err(err) => {
                        read_only_err = true;
                    }
                    Err(err) => {
                        auto_sync_failed = true;
                        warnings.push(format!(
                            "auto-sync failed ({err}); answering from stale index"
                        ));
                    }
                }
            }
            _ if panograph_manifest.is_file() => {
                let t0 = Instant::now();
                let sync_opts = SyncOptions {
                    lock_timeout: Some(AUTO_SYNC_LOCK_TIMEOUT),
                    ..SyncOptions::default()
                };
                match sync_project(&open_root, &loaded.effective, &sync_opts) {
                    Ok(rep) => {
                        sync_ms = t0.elapsed().as_secs_f64() * 1000.0;
                        dirty_synced =
                            u32::try_from(rep.added_files + rep.modified_files + rep.deleted_files)
                                .unwrap_or(u32::MAX);
                        did_auto_sync = !matches!(rep.mode, pano_resolve::SyncMode::NoOp);
                    }
                    Err(ResolveError::Storage(StorageError::LockHeld { .. })) => {
                        auto_sync_failed = true;
                        warnings.push(
                            "write.lock is held by another pano process; answering from last committed snapshot (not_synced)"
                                .to_string(),
                        );
                    }
                    Err(ref err) if is_read_only_resolve_err(err) => {
                        read_only_err = true;
                    }
                    Err(err) => {
                        auto_sync_failed = true;
                        warnings.push(format!(
                            "auto-sync failed ({err}); answering from stale index"
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    let engine = QueryEngine::open_with_options(
        &open_root,
        EngineOpenOptions {
            cwd: Some(cwd),
            ..EngineOpenOptions::default()
        },
    )
    .map_err(|e| e.to_string())?;

    let mut freshness = engine.freshness();
    if read_only_err || freshness.read_only {
        freshness.mode = FreshnessMode::ReadOnly;
        freshness.read_only = true;
    }
    if auto_sync_failed || (!allow_auto_sync && !freshness.read_only && !freshness.legacy_compat) {
        freshness.mode = FreshnessMode::NotSynced;
    } else if did_auto_sync && !freshness.read_only {
        freshness.mode = FreshnessMode::Synced;
        freshness.sync_ms = sync_ms;
        freshness.dirty_files_synced = dirty_synced;
    } else if sync_ms > 0.0 {
        freshness.sync_ms = sync_ms;
    }

    if (read_only_err || freshness.read_only)
        && allow_auto_sync
        && !auto_sync_failed
        && has_unsynced_changes(&open_root, &loaded.effective).unwrap_or(false)
    {
        warnings.push(
            "index is read-only with unsynced workspace changes; answering from committed snapshot (read_only)"
                .to_string(),
        );
    }

    Ok((
        OpenedRepo {
            repo_root: open_root,
            active_repo_prefix,
            engine,
            freshness,
            warnings,
        },
        loaded.effective,
    ))
}

// =============================================================================
// 1. `pano find <expr>`
// =============================================================================

pub fn run_find(cli: &Cli, args: &FindArgs) -> Result<ExitCode, String> {
    let expr = args.expr.join(" ").trim().to_string();
    if expr.is_empty() {
        return Err("`pano find` requires a non-empty query or selector expression".to_string());
    }
    if args.lines.is_some() && matches!(args.mode, FindMode::Flow | FindMode::Map) {
        return Err(format!(
            "`--lines` reads source, so it cannot be used with `--mode {}`",
            args.mode.as_str()
        ));
    }

    // Check remote configuration before touching local index (supports `--remote-mode remote-only`
    // even in an unindexed directory!).
    let cwd = resolve_cwd(cli)?;
    let discovery_opt = discover_repo(&cwd).ok();
    let repo_root_opt = discovery_opt.as_ref().map(|d| d.root());
    let env_overrides = load_env_overrides().map_err(|e| e.to_string())?;
    let cli_overrides = build_cli_overrides(cli);
    let loaded = load_effective_config(repo_root_opt, &env_overrides, &cli_overrides)
        .map_err(|e| e.to_string())?;

    let mut fallback_warnings = Vec::new();
    if let Some(remote_url) = loaded.effective.remote.url.as_deref() {
        let token = resolve_remote_token(cli, loaded.effective.remote.token_env.as_deref());
        let remote_fmt = if wants_json(cli) {
            "json"
        } else {
            match resolve_wire_format(cli) {
                WireFormat::Raw => "raw",
                WireFormat::Tree | WireFormat::Tty => "tree",
            }
        };
        let mut qargs = serde_json::Map::new();
        qargs.insert("query".to_string(), json!(expr));
        qargs.insert("max_chars".to_string(), json!(args.max_chars));
        if let Some(range) = args.lines {
            let count = range.end - range.start + 1;
            if count > MCP_READ_MAX_LINES {
                return Err(format!(
                    "a remote read returns at most {MCP_READ_MAX_LINES} lines; `--lines {}..{}` asks for {count}",
                    range.start, range.end
                ));
            }
            qargs.insert("mode".to_string(), json!("read"));
            qargs.insert("offset".to_string(), json!(range.start));
            qargs.insert("limit".to_string(), json!(count));
        } else {
            qargs.insert("mode".to_string(), json!(args.mode.as_str()));
        }
        if let Some(epoch) = args.epoch {
            qargs.insert("epoch".to_string(), json!(epoch));
        }

        match remote_v1_query(
            remote_url,
            token.as_deref(),
            "query",
            remote_fmt,
            serde_json::Value::Object(qargs),
        ) {
            Ok(resp) => {
                let text = String::from_utf8_lossy(&resp.body);
                crate::write_stdout(&text);
                if !text.ends_with('\n') {
                    crate::write_stdout_line("");
                }
                return Ok(ExitCode::SUCCESS);
            }
            Err(err) => {
                if loaded.effective.remote.mode == RemoteMode::RemoteOnly {
                    return Err(err);
                }
                fallback_warnings.push(format!(
                    "remote query failed ({err}); falling back to local index"
                ));
            }
        }
    }

    let (opened, _cfg) = open_repo_engine(cli, !args.no_sync)?;
    let engine = &opened.engine;

    if let Some(range) = args.lines {
        for w in &fallback_warnings {
            eprintln!("warning: {w}");
        }
        return emit_line_range(cli, &opened, &cwd, &expr, range, args.max_chars);
    }

    if args.mode == FindMode::Map {
        return emit_map_result(
            cli,
            &opened.repo_root,
            engine,
            opened.freshness,
            &opened.warnings,
            Some(expr.as_str()),
            opened.active_repo_prefix.as_deref(),
        );
    }

    let find_opts = FindOptions {
        limit: args.limit,
        max_chars: args.max_chars,
        include_flows: args.mode != FindMode::Read,
        include_blast: args.mode == FindMode::Auto,
        strict_selector: args.strict_selector,
        cwd: Some(cwd.clone()),
        active_repo_prefix: opened.active_repo_prefix.clone(),
        repo_filter: cli_repo_filter(cli),
        ..FindOptions::default()
    };
    let mut res = engine.find(&expr, &find_opts).map_err(|e| e.to_string())?;
    for w in fallback_warnings {
        res.warnings.push(w);
    }

    // In explicit `--mode flow`, if `find` did not synthesize a flow yet and we have 2+ tokens,
    // attempt a direct `flow(first, last)` query.
    if args.mode == FindMode::Flow && res.flows.is_empty() {
        let parts: Vec<&str> = expr.split_whitespace().collect();
        if parts.len() >= 2 {
            if let Ok(flow_res) =
                engine.flow(parts[0], parts[parts.len() - 1], &FlowOptions::default())
            {
                res.flows = flow_res.paths;
                res.dynamic_boundaries.extend(flow_res.dynamic_boundaries);
                res.warnings.extend(flow_res.warnings);
            }
        }
        if res.flows.is_empty() && !res.warnings.iter().any(|w| w.starts_with(NO_PATH_PREFIX)) {
            res.warnings.push(format!("{NO_PATH_PREFIX} for `{expr}`"));
        }
    }

    let wire_fmt = resolve_wire_format(cli);
    let mut tag = freshness_tag(&opened.freshness);
    if !engine.nested_repos().is_empty() {
        if let Some(pfx) = opened.active_repo_prefix.as_deref() {
            tag.push_str(&format!(
                " · [umbrella: {} repos · cwd: repo:{pfx}]",
                engine.nested_repos().len()
            ));
        } else {
            tag.push_str(&format!(
                " · [umbrella: {} repos]",
                engine.nested_repos().len()
            ));
        }
    }
    let knapsack_opts = KnapsackOptions {
        max_chars: args.max_chars.saturating_sub(tag.len()),
        format: wire_fmt,
        tty: TtyStyle::default(),
        osc8_mapper: Some(engine.mapper().clone()),
        ..KnapsackOptions::default()
    };
    let mut seen_session = args.epoch.map(SeenSession::new);
    let packed = pack_find_result(engine, &res, &knapsack_opts, seen_session.as_mut());

    if wants_json(cli) {
        let mut envelope = PanoEnvelope::new(
            "find",
            Some(expr),
            opened.repo_root.display().to_string(),
            engine.snapshot_epoch(),
            opened.freshness,
            json!({
                "mode": args.mode.as_str(),
                "result": res,
                "packed": packed,
            }),
        )
        .with_truncated(packed.truncated);
        for w in &opened.warnings {
            envelope = envelope.with_warning(w.clone());
        }
        for w in &envelope.data["result"]["warnings"]
            .as_array()
            .cloned()
            .unwrap_or_default()
        {
            if let Some(s) = w.as_str() {
                envelope = envelope.with_warning(s);
            }
        }
        return Ok(emit_json(&envelope));
    }

    for w in &opened.warnings {
        crate::write_stdout_line(&format!("WARN: {w}"));
    }
    let text = append_to_find_header(&packed.text, &tag);
    crate::write_stdout(&text);
    if !text.ends_with('\n') {
        crate::write_stdout_line("");
    }
    Ok(ExitCode::SUCCESS)
}

/// Index state for the `find` header line. It matches the JSON envelope's `freshness`.
fn freshness_tag(freshness: &Freshness) -> String {
    let state = if freshness.legacy_compat {
        "legacy read-only index".to_string()
    } else if freshness.read_only {
        "read-only index".to_string()
    } else if freshness.dirty_files_synced > 0 {
        format!(
            "synced {} file(s) in {:.1}ms",
            freshness.dirty_files_synced, freshness.sync_ms
        )
    } else if freshness.sync_ms > 0.0 {
        "fresh".to_string()
    } else {
        // `--no-sync`, or the sync did not run: the index may be behind the working tree.
        "not synced".to_string()
    };
    format!(" · [{state}]")
}

/// Append `tag` to the `PANO: find` / `# find` line, which may follow a warning banner.
fn append_to_find_header(text: &str, tag: &str) -> String {
    let mut out = String::with_capacity(text.len() + tag.len());
    let mut done = false;
    for line in text.split_inclusive('\n') {
        let is_header = !done
            && ["PANO:", "\x1b[1mPANO:", "# find "]
                .iter()
                .any(|p| line.starts_with(p));
        if is_header {
            out.push_str(line.trim_end_matches('\n'));
            out.push_str(tag);
            out.push('\n');
            done = true;
        } else {
            out.push_str(line);
        }
    }
    out
}

/// `pano find <file> --lines A..B`: print a numbered source range of one indexed file.
fn emit_line_range(
    cli: &Cli,
    opened: &OpenedRepo,
    cwd: &Path,
    raw_path: &str,
    range: LineRange,
    max_chars: usize,
) -> Result<ExitCode, String> {
    let engine = &opened.engine;
    let file_path = resolve_indexed_file(
        engine,
        &opened.repo_root,
        cwd,
        raw_path,
        opened.active_repo_prefix.as_deref(),
    )
    .ok_or_else(|| {
        format!("`{raw_path}` is not an indexed file; `--lines` needs a file path from the repository root")
    })?;
    let (file_path, lines) = engine
        .read_source_lines_with_prefix(
            &file_path,
            range.start,
            range.end,
            opened.active_repo_prefix.as_deref(),
        )
        .ok_or_else(|| format!("could not read `{file_path}` from disk"))?;
    let Some(&(last_line, _)) = lines.last() else {
        let total = engine
            .read_source_lines_with_prefix(
                &file_path,
                1,
                u32::MAX,
                opened.active_repo_prefix.as_deref(),
            )
            .map_or(0, |(_, all)| all.len());
        return Err(format!(
            "`{file_path}` has {total} line(s); line {} is past the end",
            range.start
        ));
    };

    if wants_json(cli) {
        let envelope = PanoEnvelope::new(
            "find",
            Some(raw_path.to_string()),
            opened.repo_root.display().to_string(),
            engine.snapshot_epoch(),
            opened.freshness.clone(),
            json!({
                "mode": "read",
                "result": {
                    "file_path": file_path,
                    "start_line": range.start,
                    "end_line": last_line,
                    "lines": lines,
                },
            }),
        );
        return Ok(emit_json(&envelope));
    }

    let mut out = format!("READ: {file_path}:{}-{last_line}\n", range.start);
    for (idx, (number, text)) in lines.iter().enumerate() {
        let entry = format!("{number}\t{text}\n");
        if idx > 0 && out.len() + entry.len() > max_chars {
            out.push_str(&format!(
                "... [L{number}-L{last_line} omitted — pano find {file_path} --lines {number}..{last_line}]\n"
            ));
            break;
        }
        out.push_str(&entry);
    }
    crate::write_stdout(&out);
    Ok(ExitCode::SUCCESS)
}

/// Map a path from the repository root, the working directory, or the filesystem root to its
/// indexed repo-relative path.
fn resolve_indexed_file(
    engine: &QueryEngine,
    repo_root: &Path,
    cwd: &Path,
    raw: &str,
    active_repo_prefix: Option<&str>,
) -> Option<String> {
    let direct = raw.trim().trim_start_matches("./");
    if engine.file_by_path(direct).is_some() {
        return Some(direct.to_string());
    }
    if let Some(pfx) = active_repo_prefix.map(|p| p.trim_matches('/')).filter(|p| !p.is_empty()) {
        let cand = format!("{pfx}/{direct}");
        if engine.file_by_path(&cand).is_some() {
            return Some(cand);
        }
    }
    let root = fs::canonicalize(repo_root).ok()?;
    let full = fs::canonicalize(cwd.join(raw.trim())).ok()?;
    let rel = full.strip_prefix(&root).ok()?;
    let rel = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    engine.file_by_path(&rel).is_some().then_some(rel)
}

// =============================================================================
// 2. `pano blast <expr>`
// =============================================================================

#[derive(Debug, Serialize)]
struct BlastCliReport {
    target: String,
    depth: u8,
    blast: BlastResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    coverage_import: Option<ImportCoverageReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    simulation: Option<SimulationReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tia: Option<TiaReport>,
}

pub fn run_blast(cli: &Cli, args: &BlastArgs) -> Result<ExitCode, String> {
    let expr = args.expr.join(" ").trim().to_string();
    if expr.is_empty() {
        return Err("`pano blast` requires a target symbol or expression".to_string());
    }

    let (mut opened, _cfg) = open_repo_engine(cli, !args.no_sync)?;
    let mut coverage_import = None;

    if let Some(cov_path) = &args.coverage {
        let raw = fs::read_to_string(cov_path)
            .map_err(|e| format!("failed to read coverage file '{}': {e}", cov_path.display()))?;
        let db = open_db_rw(opened.engine.db_path()).map_err(|e| e.to_string())?;
        let imported = import_coverage_into_db(&db, &opened.engine, &raw, CoverageFormat::Auto, None)
            .map_err(|e| e.to_string())?;
        drop(db);
        coverage_import = Some(imported);
        // Reopen engine so freshly persisted `[OBS]` observed edges are visible to blast/TIA.
        opened.engine = QueryEngine::open_with_options(
            &opened.repo_root,
            EngineOpenOptions::default(),
        )
        .map_err(|e| e.to_string())?;
    }

    let engine = &opened.engine;
    let mut blast = engine
        .blast_scoped(
            &expr,
            args.depth,
            0,
            cli_repo_filter(cli).as_deref(),
            opened.active_repo_prefix.as_deref(),
        )
        .map_err(|e| e.to_string())?;

    let simulation = if let Some(sim_spec) = &args.sim {
        let edit = parse_virtual_edit(sim_spec, args.sim_arg.as_deref(), &expr)?;
        Some(simulate_edit(engine, edit).map_err(|e| e.to_string())?)
    } else {
        None
    };

    // The name of a table also finds unrelated symbols. The simulation knows the sites of the column.
    let simulated_by_column = simulation.as_ref().is_some_and(|sim: &SimulationReport| {
        sim.target_resolved && matches!(sim.edit, VirtualEdit::DropColumn { .. })
    });
    if simulated_by_column && let Some(sim) = &simulation {
        let sites: Vec<NodeId> = sim.resolved_targets.iter().map(|d| d.nid).collect();
        blast = engine.blast_nodes(&sites, args.depth);
    }

    let tia = if args.tests || coverage_import.is_some() {
        let seed_nids = if simulated_by_column {
            blast.seeds.iter().map(|s| s.nid).collect()
        } else {
            engine.blast_test_seeds(&expr, &blast)
        };
        Some(tia_for_symbols(engine, &seed_nids, args.depth))
    } else {
        None
    };

    let unresolved = simulation
        .as_ref()
        .and_then(|sim: &SimulationReport| sim.unresolved_reason.clone());

    // A simulation that resolved its target proves that the target exists.
    let missing = (simulation.as_ref().is_none_or(|sim| !sim.target_resolved)
        && engine.is_blast_target_missing(&expr, &blast))
    .then(|| engine.missing_report(std::slice::from_ref(&expr)).trim_end().to_string());

    let report = BlastCliReport {
        target: expr.clone(),
        depth: args.depth,
        blast,
        coverage_import,
        simulation,
        tia,
    };

    if wants_json(cli) {
        let mut env = PanoEnvelope::new(
            "blast",
            Some(expr),
            opened.repo_root.display().to_string(),
            engine.snapshot_epoch(),
            opened.freshness,
            &report,
        );
        for w in &opened.warnings {
            env = env.with_warning(w.clone());
        }
        let failed = unresolved.is_some() || missing.is_some();
        if let Some(missing) = missing {
            env = env.with_warning(missing);
        }
        let code = emit_json(&env);
        return Ok(if failed {
            ExitCode::from(1)
        } else {
            code
        });
    }

    for w in &opened.warnings {
        outln!("WARN: {w}");
    }
    let use_tree_paths = !matches!(cli.format, OutputFormat::Raw);
    print_blast_report(&report, missing.as_deref(), args.limit, use_tree_paths);
    match unresolved {
        Some(reason) => Err(format!("simulation target not resolved: {reason}")),
        None if missing.is_some() => Ok(ExitCode::from(1)),
        None => Ok(ExitCode::SUCCESS),
    }
}

fn parse_virtual_edit(
    sim_spec: &str,
    explicit_arg: Option<&str>,
    target: &str,
) -> Result<VirtualEdit, String> {
    let trimmed = sim_spec.trim();
    let (op, inline_arg) = match trimmed.split_once(':') {
        Some((l, r)) => (l.trim().to_ascii_lowercase(), Some(r.trim())),
        None => (trimmed.to_ascii_lowercase(), None),
    };
    let val = explicit_arg.or(inline_arg).filter(|s| !s.is_empty());

    match op.as_str() {
        "remove" | "delete" => {
            if explicit_arg.is_some() || inline_arg.is_some() {
                return Err(
                    "`--sim remove` does not accept `--to` or an inline value".to_string(),
                );
            }
            Ok(VirtualEdit::Remove {
                symbol: target.to_string(),
            })
        }
        "rename" => {
            let new_name = val.ok_or_else(|| {
                "`--sim rename` requires `--to <NEW_NAME>` or `--sim rename:<NEW_NAME>`".to_string()
            })?;
            Ok(VirtualEdit::Rename {
                symbol: target.to_string(),
                new_name: new_name.to_string(),
            })
        }
        "change_sig" | "change-sig" | "sig" => {
            let new_sig = val.ok_or_else(|| {
                "`--sim change_sig` requires `--to <NEW_SIG>` or `--sim change_sig:<NEW_SIG>`"
                    .to_string()
            })?;
            Ok(VirtualEdit::ChangeSig {
                symbol: target.to_string(),
                new_sig: new_sig.to_string(),
            })
        }
        "drop_column" | "drop-column" => {
            if let Some(col) = val {
                Ok(VirtualEdit::DropColumn {
                    table: target.to_string(),
                    column: col.to_string(),
                })
            } else if let Some((table, col)) = target.rsplit_once('.') {
                Ok(VirtualEdit::DropColumn {
                    table: table.to_string(),
                    column: col.to_string(),
                })
            } else {
                Err("`--sim drop_column` requires `<table>.<column>` or `--to <COLUMN>`".to_string())
            }
        }
        "change_route" | "change-route" => {
            let new_route = val.ok_or_else(|| {
                "`--sim change_route` requires `--to <NEW_ROUTE>` or `--sim change_route:<NEW_ROUTE>`"
                    .to_string()
            })?;
            Ok(VirtualEdit::ChangeRoute {
                old_route: target.to_string(),
                new_route: new_route.to_string(),
            })
        }
        other => Err(format!(
            "unsupported `--sim` edit '{other}' (expected remove|rename|change_sig|drop_column|change_route)"
        )),
    }
}

/// Group caller/callee rows by file (preserving first-seen file order) and merge duplicate
/// `(distance, name, via_edge_kind)` lines in the same file onto `:line1,line2`.
fn format_grouped_impact_rows(
    out: &mut String,
    rows: &[pano_query::ImpactedSymbol],
    limit: usize,
    arrow: &str,
    show_dist: bool,
    compact_path: &impl Fn(&str) -> String,
) {
    use std::fmt::Write as _;
    let shown = if limit == 0 { rows.len() } else { limit.min(rows.len()) };
    type ImpactEntry<'a> = (u8, &'a str, &'a str, Vec<u32>);
    let mut groups: Vec<(&str, Vec<ImpactEntry<'_>>)> = Vec::new();
    for c in &rows[..shown] {
        let entry_key = (c.distance, c.name.as_str(), c.via_edge_kind.as_str());
        if let Some((_, entries)) = groups.iter_mut().find(|(fp, _)| *fp == c.file_path) {
            if let Some(existing) = entries
                .iter_mut()
                .find(|(d, n, e, _)| (*d, *n, *e) == entry_key)
            {
                if !existing.3.contains(&c.start_line) {
                    existing.3.push(c.start_line);
                }
            } else {
                entries.push((entry_key.0, entry_key.1, entry_key.2, vec![c.start_line]));
            }
        } else {
            groups.push((
                &c.file_path,
                vec![(entry_key.0, entry_key.1, entry_key.2, vec![c.start_line])],
            ));
        }
    }
    for (fp, entries) in groups {
        let path_str = compact_path(fp);
        if entries.len() == 1 {
            let (dist, name, edge, lines) = &entries[0];
            let line_str: String = lines
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",");
            if show_dist {
                let _ = writeln!(out, "  {arrow} [d={dist}] {name} ({edge}) {path_str}:{line_str}");
            } else {
                let _ = writeln!(out, "  {arrow} {name} ({edge}) {path_str}:{line_str}");
            }
        } else {
            let _ = writeln!(out, "  {path_str}:");
            for (dist, name, edge, lines) in entries {
                let line_str: String = lines
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                if show_dist {
                    let _ = writeln!(out, "  {arrow} [d={dist}] {name} ({edge}) :{line_str}");
                } else {
                    let _ = writeln!(out, "  {arrow} {name} ({edge}) :{line_str}");
                }
            }
        }
    }
    if rows.len() > shown {
        let _ = writeln!(
            out,
            "  ... (+{} more; pass --limit 0 for all)",
            rows.len() - shown
        );
    }
}

fn print_blast_report(
    report: &BlastCliReport,
    missing: Option<&str>,
    limit: usize,
    use_tree_paths: bool,
) {
    use std::fmt::Write as _;

    let tests_slice = report
        .tia
        .as_ref()
        .map(|t| t.affected_tests.as_slice())
        .unwrap_or(report.blast.affected_tests.as_slice());

    let legend = if use_tree_paths {
        let mut all_paths: Vec<&str> = Vec::new();
        for s in &report.blast.seeds {
            all_paths.push(&s.file_path);
        }
        for c in &report.blast.direct_callers {
            all_paths.push(&c.file_path);
        }
        for c in &report.blast.transitive_callers {
            all_paths.push(&c.file_path);
        }
        for c in &report.blast.callees {
            all_paths.push(&c.file_path);
        }
        for cc in &report.blast.contract_consumers {
            all_paths.push(&cc.consumer_file);
        }
        if let Some(sim) = &report.simulation {
            for bc in &sim.broken_callers {
                all_paths.push(&bc.file_path);
            }
            for dc in &sim.drifted_contracts {
                all_paths.push(&dc.consumer_file);
            }
            for nc in &sim.name_collisions {
                all_paths.push(&nc.file_path);
            }
        }
        for t in tests_slice {
            all_paths.push(&t.file_path);
        }
        pano_query::PathLegend::build_prefix_legend(all_paths, 16)
    } else {
        pano_query::PathLegend::default()
    };
    let compact_path = |p: &str| -> String {
        if use_tree_paths {
            legend.compact_prefix(p)
        } else {
            p.to_string()
        }
    };

    let mut body = String::new();
    if let Some(missing) = missing {
        let _ = writeln!(body, "{missing}");
    }
    for s in &report.blast.seeds {
        let _ = writeln!(
            body,
            "  seed: {} ({}) {}:{}",
            s.qualified_name,
            s.kind.as_str(),
            compact_path(&s.file_path),
            s.start_line
        );
    }
    let _ = writeln!(
        body,
        "  direct callers: {}  transitive callers: {}  callees: {}  contract consumers: {}",
        report.blast.direct_callers.len(),
        report.blast.transitive_callers.len(),
        report.blast.callees.len(),
        report.blast.contract_consumers.len()
    );
    format_grouped_impact_rows(
        &mut body,
        &report.blast.direct_callers,
        limit,
        "<-",
        true,
        &compact_path,
    );
    format_grouped_impact_rows(
        &mut body,
        &report.blast.transitive_callers,
        limit,
        "<<",
        true,
        &compact_path,
    );
    format_grouped_impact_rows(
        &mut body,
        &report.blast.callees,
        limit,
        "->",
        false,
        &compact_path,
    );

    // Group contract consumers by `(contract_type, key, consumer_file)` merging line numbers.
    {
        let rows = &report.blast.contract_consumers;
        let shown = if limit == 0 { rows.len() } else { limit.min(rows.len()) };
        let mut cgroups: Vec<(&str, &str, &str, Vec<u32>)> = Vec::new();
        for cc in &rows[..shown] {
            let key = (
                cc.contract_type.as_str(),
                cc.key.as_str(),
                cc.consumer_file.as_str(),
            );
            if let Some(existing) = cgroups
                .iter_mut()
                .find(|(ct, k, fp, _)| (*ct, *k, *fp) == key)
            {
                if !existing.3.contains(&cc.consumer_line) {
                    existing.3.push(cc.consumer_line);
                }
            } else {
                cgroups.push((key.0, key.1, key.2, vec![cc.consumer_line]));
            }
        }
        for (ct, key, fp, lines) in cgroups {
            let line_str: String = lines
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let _ = writeln!(
                body,
                "  CONTRACT {ct} {key} -> {}:{line_str}",
                compact_path(fp)
            );
        }
        if rows.len() > shown {
            let _ = writeln!(
                body,
                "  ... (+{} more; pass --limit 0 for all)",
                rows.len() - shown
            );
        }
    }

    if let Some(cov) = &report.coverage_import {
        let _ = writeln!(
            body,
            "COVERAGE IMPORT: {:?} — {} observed edges ({} files, {} symbols)",
            cov.format, cov.edges_written, cov.files_matched, cov.symbols_covered
        );
    }

    if let Some(sim) = &report.simulation {
        let _ = writeln!(
            body,
            "SIMULATION ({} us, breaking={}): {}",
            sim.elapsed_us,
            sim.breaking_label(),
            sim.summary
        );
        for w in &sim.warnings {
            let _ = writeln!(body, "  WARNING: {w}");
        }
        let bc_shown = if limit == 0 {
            sim.broken_callers.len()
        } else {
            limit.min(sim.broken_callers.len())
        };
        for bc in &sim.broken_callers[..bc_shown] {
            let tag = match bc.severity {
                pano_query::BreakSeverity::Breaking => "BROKEN",
                pano_query::BreakSeverity::Warning => "WARN",
            };
            let _ = writeln!(
                body,
                "  {tag} [{:?}] {} ({}:{}) — {}",
                bc.severity,
                bc.name,
                compact_path(&bc.file_path),
                bc.line,
                bc.reason
            );
        }
        if sim.broken_callers.len() > bc_shown {
            let _ = writeln!(
                body,
                "  ... (+{} more; pass --limit 0 for all)",
                sim.broken_callers.len() - bc_shown
            );
        }
        let dc_shown = if limit == 0 {
            sim.drifted_contracts.len()
        } else {
            limit.min(sim.drifted_contracts.len())
        };
        for dc in &sim.drifted_contracts[..dc_shown] {
            let _ = writeln!(
                body,
                "  DRIFT [{:?}] {} {} ({}:{}) — {}",
                dc.severity,
                dc.contract_type.as_str(),
                dc.key,
                compact_path(&dc.consumer_file),
                dc.consumer_line,
                dc.reason
            );
        }
        if sim.drifted_contracts.len() > dc_shown {
            let _ = writeln!(
                body,
                "  ... (+{} more; pass --limit 0 for all)",
                sim.drifted_contracts.len() - dc_shown
            );
        }
        let nc_shown = if limit == 0 {
            sim.name_collisions.len()
        } else {
            limit.min(sim.name_collisions.len())
        };
        for nc in &sim.name_collisions[..nc_shown] {
            let _ = writeln!(
                body,
                "  COLLISION {} ({}:{})",
                nc.existing_qualified_name,
                compact_path(&nc.file_path),
                nc.line
            );
        }
        if sim.name_collisions.len() > nc_shown {
            let _ = writeln!(
                body,
                "  ... (+{} more; pass --limit 0 for all)",
                sim.name_collisions.len() - nc_shown
            );
        }
    }

    if !tests_slice.is_empty() {
        let _ = writeln!(body, "TESTS ({}, within depth {}):", tests_slice.len(), report.depth);
        let shown = if limit == 0 {
            tests_slice.len()
        } else {
            limit.min(tests_slice.len())
        };
        let mut tgroups: Vec<(&str, Vec<&pano_query::AffectedTest>)> = Vec::new();
        for t in &tests_slice[..shown] {
            if let Some((_, list)) = tgroups.iter_mut().find(|(fp, _)| *fp == t.file_path) {
                list.push(t);
            } else {
                tgroups.push((&t.file_path, vec![t]));
            }
        }
        for (fp, list) in tgroups {
            let path_str = compact_path(fp);
            if list.len() == 1 {
                let t = list[0];
                let tag = match t.evidence {
                    TestEvidence::Observed => "[OBS]",
                    TestEvidence::Both => "[OBS+STATIC]",
                    TestEvidence::Static => "[STATIC]",
                };
                let _ = writeln!(
                    body,
                    "  {tag} {} ({path_str}, d={}, hits={})",
                    t.test_name, t.distance, t.hit_count
                );
            } else {
                let _ = writeln!(body, "  {path_str}:");
                for t in list {
                    let tag = match t.evidence {
                        TestEvidence::Observed => "[OBS]",
                        TestEvidence::Both => "[OBS+STATIC]",
                        TestEvidence::Static => "[STATIC]",
                    };
                    let _ = writeln!(
                        body,
                        "  {tag} {} (d={}, hits={})",
                        t.test_name, t.distance, t.hit_count
                    );
                }
            }
        }
        if tests_slice.len() > shown {
            let _ = writeln!(
                body,
                "  ... (+{} more; pass --limit 0 for all)",
                tests_slice.len() - shown
            );
        }
    }

    outln!(
        "BLAST: {} (depth {}, {} seed(s))",
        report.target,
        report.depth,
        report.blast.seeds.len()
    );
    if use_tree_paths {
        let (pruned, rewritten) = legend.prune_and_renumber_profitable(&body);
        let paths_header = pruned.render_header();
        if !paths_header.is_empty() {
            out!("{paths_header}");
        }
        out!("{rewritten}");
    } else {
        out!("{body}");
    }
}

// =============================================================================
// 3. `pano check` Query / Hygiene / Contracts / Cycles / Implementations
// =============================================================================

#[derive(Debug, Serialize)]
struct CheckQueryReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    dead: Option<DeadCodeReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    orphans: Option<UnreachableFilesReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    contracts: Option<ContractsReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cycles: Option<Vec<ImportCycle>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    communities: Option<CommunityReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    chokepoints: Option<ChokepointReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bridges: Option<BridgeReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    implementations: Option<TypeHierarchyResult>,
}

pub fn run_check_query(cli: &Cli, args: &CheckArgs) -> Result<ExitCode, String> {
    let (opened, _cfg) = open_repo_engine(cli, !args.no_sync)?;
    let engine = &opened.engine;
    let repo_filter = cli_repo_filter(cli);
    let active_pfx = opened.active_repo_prefix.as_deref();
    let scoped_prefixes = repo_filter
        .as_deref()
        .map(|pat| engine.match_repo_prefixes(Some(pat), active_pfx));
    let in_scope = |path: &str| -> bool {
        let Some(ref prefixes) = scoped_prefixes else {
            return true;
        };
        prefixes.iter().any(|pfx| {
            let p = pfx.trim_matches('/');
            !p.is_empty()
                && path
                    .strip_prefix(p)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    };

    let dead = args.dead.then(|| {
        let mut r = analyze_dead_code(engine, DeadMode::default());
        if scoped_prefixes.is_some() {
            r.dead_symbols.retain(|s| in_scope(&s.file_path));
        }
        r
    });
    let orphans = args.orphans.then(|| {
        let mut r = find_unreachable_files(engine, OrphanMode::default());
        if scoped_prefixes.is_some() {
            r.orphans.retain(|f| in_scope(&f.path));
        }
        r
    });
    let contracts = if let Some(filter) = &args.contracts {
        let mut cq = parse_contract_query(filter);
        if let Some(ref pat) = repo_filter {
            cq.pkg_ids = Some(
                engine
                    .package_ids_for_repo_pattern(Some(pat), active_pfx)
                    .into_iter()
                    .collect(),
            );
        }
        Some(engine.contracts(&cq).map_err(|e| e.to_string())?)
    } else {
        None
    };
    let cycles = if args.cycles {
        match &scoped_prefixes {
            Some(prefixes) if prefixes.is_empty() => Some(Vec::new()),
            Some(prefixes) => {
                let expr = format!("repo:{}", prefixes.join(","));
                Some(engine.map(Some(&expr)).map_err(|e| e.to_string())?.cycles)
            }
            None => Some(engine.map(None).map_err(|e| e.to_string())?.cycles),
        }
    } else {
        None
    };
    let communities = args.communities.then(|| {
        let mut r = detect_communities(engine, args.gamma.unwrap_or(DEFAULT_LEIDEN_GAMMA));
        if scoped_prefixes.is_some() {
            for c in &mut r.communities {
                c.files.retain(|f| in_scope(f));
                c.size = c.files.len();
            }
            r.communities.retain(|c| !c.files.is_empty());
        }
        r
    });
    let chokepoints = args.chokepoints.then(|| {
        let mut r = detect_chokepoints(engine);
        if scoped_prefixes.is_some() {
            r.chokepoints.retain(|n| in_scope(&n.file));
        }
        r
    });
    let bridges = args.bridges.then(|| {
        let mut r = detect_bridges(engine);
        if scoped_prefixes.is_some() {
            r.articulation_points.retain(|n| in_scope(&n.file));
            r.bridges.retain(|(a, b)| in_scope(a) || in_scope(b));
        }
        r
    });
    let implementations = if let Some(sym) = &args.impl_symbol {
        Some(engine.implementations(sym).map_err(|e| e.to_string())?)
    } else {
        None
    };

    let report = CheckQueryReport {
        dead,
        orphans,
        contracts,
        cycles,
        communities,
        chokepoints,
        bridges,
        implementations,
    };

    let missing_impl_warning = report
        .implementations
        .as_ref()
        .filter(|im| im.targets.is_empty())
        .and(args.impl_symbol.as_ref())
        .map(|symbol| engine.missing_report(std::slice::from_ref(symbol)).trim_end().to_owned());

    if wants_json(cli) {
        let mut env = PanoEnvelope::new(
            "check",
            Some("audit".to_string()),
            opened.repo_root.display().to_string(),
            engine.snapshot_epoch(),
            opened.freshness,
            report,
        );
        for w in &opened.warnings {
            env.warnings.push(w.clone());
        }
        if let Some(warning) = &missing_impl_warning {
            env.warnings.push(warning.clone());
        }
        let code = emit_json(&env);
        if code != ExitCode::SUCCESS {
            return Ok(code);
        }
        return Ok(if missing_impl_warning.is_some() {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        });
    }

    for w in &opened.warnings {
        outln!("WARN: {w}");
    }

    let limit = if args.limit == 0 {
        usize::MAX
    } else {
        args.limit
    };
    let print_omitted = |total: usize| {
        if total > limit {
            outln!("  ... (+{} more; pass --limit 0 for all)", total - limit);
        }
    };

    if let Some(d) = &report.dead {
        outln!(
            "DEAD CODE: {} candidate(s) (inspected {}, excluded {})",
            d.dead_symbols.len(),
            d.total_symbols_inspected,
            d.exclusion_total
        );
        for c in d.dead_symbols.iter().take(limit) {
            outln!(
                "  {} ({}) {}:{}",
                c.qualified_name,
                c.kind.as_str(),
                c.file_path,
                c.start_line
            );
        }
        print_omitted(d.dead_symbols.len());
    }
    if let Some(o) = &report.orphans {
        outln!(
            "ORPHAN FILES: {} unreachable (inspected {}, roots {})",
            o.orphans.len(),
            o.total_files_inspected,
            o.root_files_count
        );
        for f in o.orphans.iter().take(limit) {
            outln!("  {} ({} nodes, pkg={})", f.path, f.node_count, f.pkg_name);
        }
        print_omitted(o.orphans.len());
    }
    if let Some(c) = &report.contracts {
        outln!(
            "CONTRACTS: {} group(s) (matched={}, orphan={}, drift={}, undef={})",
            c.groups.len(),
            c.matched_count,
            c.orphan_count,
            c.drift_count,
            c.undef_count
        );
        for g in c.groups.iter().take(limit) {
            outln!(
                "  [{:?}] {} {} (producers={}, consumers={}, schemas={}, migrations={})",
                g.status,
                g.contract_type.as_str(),
                g.key,
                g.producers.len(),
                g.consumers.len(),
                g.schemas.len(),
                g.migrations.len()
            );
        }
        print_omitted(c.groups.len());
        let filter = args.contracts.as_deref().unwrap_or_default();
        if c.groups.is_empty() && !filter.is_empty() {
            outln!("  nothing matches `{filter}`; run `pano check --contracts` to list every contract");
        }
    }
    if let Some(cyc) = &report.cycles {
        outln!("IMPORT CYCLES (Tarjan SCC): {}", cyc.len());
        for c in cyc.iter().take(limit) {
            outln!("  cycle ({} files): {}", c.files.len(), c.files.join(" -> "));
        }
        print_omitted(cyc.len());
    }
    if let Some(comm) = &report.communities {
        outln!(
            "COMMUNITIES (Leiden, gamma={:.2}): {} cluster(s), {} active files (isolates={}, barrels={}, splits={}, Q={:.3}, MoJoFM={:.1}%, ARI={:.3})",
            comm.gamma,
            comm.communities.len(),
            comm.active_files,
            comm.isolates_filtered,
            comm.barrels_excluded.len(),
            comm.oversized_splits,
            comm.modularity,
            comm.mojofm_vs_dirs,
            comm.ari_vs_dirs
        );
        if !comm.barrels_excluded.is_empty() {
            outln!("  barrels excluded: {}", comm.barrels_excluded.join(", "));
        }
        for c in comm.communities.iter().take(limit) {
            let preview: Vec<&str> = c.files.iter().take(5).map(String::as_str).collect();
            let more = if c.files.len() > 5 {
                format!(" (+{} more)", c.files.len() - 5)
            } else {
                String::new()
            };
            outln!(
                "  #{} [{}] size={} cohesion={:.2}: {}{more}",
                c.id,
                c.label,
                c.size,
                c.cohesion,
                preview.join(", ")
            );
        }
        print_omitted(comm.communities.len());
    }
    if let Some(cp) = &report.chokepoints {
        outln!(
            "CHOKEPOINTS (Lengauer-Tarjan): {} chokepoint(s), {} reachable / {} active (pruned={}, roots={})",
            cp.chokepoints.len(),
            cp.reachable_files,
            cp.active_files,
            cp.unreachable_pruned,
            cp.roots.len()
        );
        for node in cp.chokepoints.iter().take(limit) {
            let idom = node.idom.as_deref().unwrap_or("<root>");
            outln!(
                "  {} dominates={} idom={} in={} out={}",
                node.file,
                node.dominated_count,
                idom,
                node.in_degree,
                node.out_degree
            );
        }
        print_omitted(cp.chokepoints.len());
    }
    if let Some(br) = &report.bridges {
        outln!(
            "BRIDGES (Iterative Tarjan): {} articulation point(s), {} bridge(s), {} active files (isolates={}, components={})",
            br.articulation_points.len(),
            br.bridges.len(),
            br.active_files,
            br.isolates_filtered,
            br.connected_components
        );
        for ap in br.articulation_points.iter().take(limit) {
            outln!(
                "  AP {} splits={} degree={}",
                ap.file,
                ap.components_split,
                ap.degree
            );
        }
        print_omitted(br.articulation_points.len());
        for (a, b) in br.bridges.iter().take(limit) {
            outln!("  BRIDGE {a} <-> {b}");
        }
        print_omitted(br.bridges.len());
    }
    if let Some(im) = &report.implementations {
        outln!(
            "IMPLEMENTATIONS: {} target(s), {} ancestor(s), {} subtype(s)",
            im.targets.len(),
            im.ancestors.len(),
            im.implementation_count
        );
        if im.targets.is_empty() && let Some(symbol) = &args.impl_symbol {
            outln!("{}", engine.missing_report(std::slice::from_ref(symbol)).trim_end());
        }
        for a in &im.ancestors {
            outln!(
                "  ancestor [d={}] {} ({}) {}:{}",
                a.depth,
                a.name,
                a.edge_kind.as_str(),
                a.file_path,
                a.start_line
            );
        }
        for s in &im.subtypes {
            outln!(
                "  subtype  [d={}] {} ({}) {}:{}",
                s.depth,
                s.name,
                s.edge_kind.as_str(),
                s.file_path,
                s.start_line
            );
        }
    }

    if missing_impl_warning.is_some() {
        return Ok(ExitCode::from(1));
    }
    Ok(ExitCode::SUCCESS)
}

fn parse_contract_query(filter: &str) -> ContractQuery {
    let mut cq = ContractQuery::default();
    let trimmed = filter.trim();
    if trimmed.is_empty() {
        return cq;
    }
    for tok in trimmed.split(|c: char| c == ',' || c.is_whitespace()) {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        match t.to_ascii_lowercase().as_str() {
            "all" | "*" => {}
            "http" | "route" | "api" => cq.types.push(ContractKind::Http),
            "sql" | "table" | "db" => {
                cq.types.push(ContractKind::Table);
                cq.types.push(ContractKind::Migration);
            }
            "migration" => cq.types.push(ContractKind::Migration),
            "openapi" => cq.types.push(ContractKind::OpenApi),
            "temporal" => cq.types.push(ContractKind::Temporal),
            "topic" | "queue" | "event" => cq.types.push(ContractKind::Topic),
            "ws" | "websocket" => cq.types.push(ContractKind::Ws),
            "grpc" | "rpc" => cq.types.push(ContractKind::Grpc),
            "graphql" | "gql" => cq.types.push(ContractKind::GraphQl),
            "env" => cq.types.push(ContractKind::Env),
            "matched" => cq.statuses.push(ContractStatus::Matched),
            "orphan" => cq.statuses.push(ContractStatus::Orphan),
            "drift" => cq.statuses.push(ContractStatus::Drift),
            "undef" => cq.statuses.push(ContractStatus::Undef),
            _ => cq.key_contains = Some(t.to_string()),
        }
    }
    cq
}

// =============================================================================
// 4. `pano map [expr]`
// =============================================================================

pub fn run_map(cli: &Cli, args: &MapArgs) -> Result<ExitCode, String> {
    let expr = args.expr.join(" ").trim().to_string();
    let (opened, _cfg) = open_repo_engine(cli, true)?;
    emit_map_result(
        cli,
        &opened.repo_root,
        &opened.engine,
        opened.freshness,
        &opened.warnings,
        (!expr.is_empty()).then_some(expr.as_str()),
        opened.active_repo_prefix.as_deref(),
    )
}

fn emit_map_result(
    cli: &Cli,
    repo_root: &Path,
    engine: &QueryEngine,
    freshness: Freshness,
    warnings: &[String],
    filter: Option<&str>,
    active_repo_prefix: Option<&str>,
) -> Result<ExitCode, String> {
    let repo_filter = cli_repo_filter(cli);
    let map: MapResult = if let Some(pat) = repo_filter.as_deref() {
        let prefixes = engine.match_repo_prefixes(Some(pat), active_repo_prefix);
        if prefixes.is_empty() {
            MapResult::default()
        } else {
            let repo_expr = format!("repo:{}", prefixes.join(","));
            let combined = match filter.map(str::trim).filter(|s| !s.is_empty()) {
                Some(inner) if inner.contains('|') => format!("({repo_expr}) & ({inner})"),
                Some(inner) => format!("{repo_expr} {inner}"),
                None => repo_expr,
            };
            engine.map(Some(&combined)).map_err(|e| e.to_string())?
        }
    } else {
        engine.map(filter).map_err(|e| e.to_string())?
    };
    if wants_json(cli) {
        let mut env = PanoEnvelope::new(
            "map",
            filter.map(str::to_string),
            repo_root.display().to_string(),
            engine.snapshot_epoch(),
            freshness,
            map,
        );
        for w in warnings {
            env.warnings.push(w.clone());
        }
        return Ok(emit_json(&env));
    }

    for w in warnings {
        outln!("WARN: {w}");
    }

    if !engine.nested_repos().is_empty() {
        let cwd_note = active_repo_prefix
            .map(|p| format!(" · cwd: repo:{p}"))
            .unwrap_or_default();
        outln!(
            "MAP [umbrella: {} repos{cwd_note}]: {} package(s), {} file(s), {} entrypoint(s), {} cycle(s)",
            engine.nested_repos().len(),
            map.packages.len(),
            map.files.len(),
            map.entrypoints.len(),
            map.cycles.len()
        );
    } else {
        outln!(
            "MAP: {} package(s), {} file(s), {} entrypoint(s), {} cycle(s)",
            map.packages.len(),
            map.files.len(),
            map.entrypoints.len(),
            map.cycles.len()
        );
    }
    if !map.packages.is_empty() {
        outln!("PACKAGES:");
        for pkg in &map.packages {
            outln!(
                "  {} ({}) root={} files={} nodes={} R={}",
                pkg.name,
                pkg.ecosystem,
                if pkg.root_path.is_empty() { "." } else { &pkg.root_path },
                pkg.file_count,
                pkg.node_count,
                pkg.direct_dependents
            );
        }
    }
    if !map.entrypoints.is_empty() {
        outln!("ENTRYPOINTS:");
        for ep in map.entrypoints.iter().take(15) {
            outln!("  {ep}");
        }
    }
    if !map.files.is_empty() {
        outln!("FILES (top by R direct dependents):");
        let mut sorted = map.files.clone();
        sorted.sort_by(|a, b| {
            b.direct_dependents
                .cmp(&a.direct_dependents)
                .then_with(|| a.path.cmp(&b.path))
        });
        for f in sorted.iter().take(25) {
            outln!(
                "  {} [{}] nodes={} R={} deps={}{}",
                f.path,
                f.language,
                f.node_count,
                f.direct_dependents,
                f.direct_dependencies,
                if f.is_entrypoint { " [entry]" } else { "" }
            );
        }
    }
    if !map.cycles.is_empty() {
        outln!("CYCLES (Tarjan SCC):");
        for c in &map.cycles {
            outln!("  {}", c.files.join(" -> "));
        }
    }
    Ok(ExitCode::SUCCESS)
}

// =============================================================================
// 5. `pano viz [expr]`
// =============================================================================

#[cfg(feature = "viz")]
pub fn run_viz(cli: &Cli, args: &VizArgs) -> Result<ExitCode, String> {
    use pano_viz::{
        BrowserSyncServer, BundledCallPill, CallEdgeDetail, ComponentCard, CompoundPackage,
        DEFAULT_VIEWPORT_BUDGET, DiffStatus, DynamicBoundaryCap, PortKind, PortSide,
        TerminalRenderOptions, TestStatus, ThemeMode, TypedPort, VIZ_SCHEMA_VERSION, VizGraph,
        VizMode, VizStats, layout_graph, render_html, render_laid_out_svg,
        render_terminal_preview, svg_sha256,
    };

    let (opened, _cfg) = open_repo_engine(cli, true)?;
    let engine = &opened.engine;
    let expr = args.expr.join(" ").trim().to_string();

    let mode = match args.mode {
        CliVizMode::Explore => VizMode::Explore,
        CliVizMode::Flow => VizMode::Flow,
        CliVizMode::Diff => VizMode::Diff,
        CliVizMode::Contracts => VizMode::Contracts,
    };
    let theme = match args.theme {
        CliVizTheme::Dark => ThemeMode::Dark,
        CliVizTheme::Light => ThemeMode::Light,
    };

    let map_res = engine.map(None).map_err(|e| e.to_string())?;
    let repo_name = opened
        .repo_root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repo")
        .to_string();

    let mut packages_map: BTreeMap<u32, CompoundPackage> = BTreeMap::new();
    for pkg in &map_res.packages {
        let primary_lang = pkg
            .languages
            .iter()
            .max_by_key(|(_, cnt)| *cnt)
            .map(|(l, _)| l.clone())
            .unwrap_or_else(|| "rust".to_string());
        packages_map.insert(
            pkg.pkg_id.raw(),
            CompoundPackage {
                id: format!("pkg-{}", pkg.pkg_id.raw()),
                name: pkg.name.clone(),
                language: primary_lang,
                layer_rank: 0,
                collapsed: false,
                card_ids: Vec::new(),
                direct_dependents_r: pkg.direct_dependents as u32,
                is_island: pkg.direct_dependents == 0 && map_res.packages.len() > 1,
                is_generated: false,
                diff_status: DiffStatus::Unchanged,
                hidden_unchanged_cards: 0,
                rect: None,
            },
        );
    }
    if packages_map.is_empty() {
        packages_map.insert(
            0,
            CompoundPackage {
                id: "pkg-0".to_string(),
                name: repo_name.clone(),
                language: "rust".to_string(),
                layer_rank: 0,
                collapsed: false,
                card_ids: Vec::new(),
                direct_dependents_r: 0,
                is_island: false,
                is_generated: false,
                diff_status: DiffStatus::Unchanged,
                hidden_unchanged_cards: 0,
                rect: None,
            },
        );
    }

    let diff_files: HashSet<String> = if args.diff_only || mode == VizMode::Diff {
        engine.git_diff_files(None).into_iter().collect()
    } else {
        HashSet::new()
    };

    let mut flow_nids: HashSet<NodeId> = HashSet::new();
    let (selected_nids, boundaries_raw, focus_nid) = if !expr.is_empty() {
        let find_res = engine
            .find(&expr, &FindOptions::default())
            .map_err(|e| e.to_string())?;
        for w in &find_res.warnings {
            if w.starts_with(SYNTAX_WARNING_PREFIX) || w.starts_with(NO_PATH_PREFIX) {
                eprintln!("{w}");
            }
        }
        let focus = find_res.matches.first().map(|m| m.detail.nid);
        // Focus, then whole flow paths, then the other matches: the card budget cuts the tail.
        let mut nids: Vec<NodeId> = focus.into_iter().collect();
        for &nid in find_res.flows.iter().flat_map(|p| &p.nodes) {
            flow_nids.insert(nid);
            if !nids.contains(&nid) {
                nids.push(nid);
            }
        }
        for m in &find_res.matches {
            if !nids.contains(&m.detail.nid) {
                nids.push(m.detail.nid);
            }
        }
        if nids.is_empty() {
            return Err(format!("no symbols matched `{expr}`; nothing was rendered"));
        }
        (nids, find_res.dynamic_boundaries, focus)
    } else {
        let mut nids = engine.all_live_node_ids();
        nids.sort_by_key(|&nid| {
            let fan = engine.reverse_neighbors(nid).len() + engine.forward_neighbors(nid).len();
            (std::cmp::Reverse(fan), nid.raw())
        });
        // An overview answers no question about one symbol, so nothing is dimmed.
        (nids, Vec::new(), None)
    };

    let mut cards = Vec::new();
    let mut nid_to_card: std::collections::BTreeMap<NodeId, String> =
        std::collections::BTreeMap::new();
    for nid in selected_nids.into_iter().take(DEFAULT_VIEWPORT_BUDGET) {
        let Some(d) = engine.get_node_detail(nid) else {
            continue;
        };
        let card_id = format!("sym-{}", d.nid.raw());
        let pkg_key = if packages_map.contains_key(&d.pkg_id.raw()) {
            d.pkg_id.raw()
        } else {
            *packages_map.keys().next().unwrap_or(&0)
        };
        let pkg_id = format!("pkg-{pkg_key}");
        if let Some(pkg) = packages_map.get_mut(&pkg_key) {
            pkg.card_ids.push(card_id.clone());
        }
        let diff_status = if diff_files.contains(d.file_path.as_str()) {
            DiffStatus::Modified
        } else {
            DiffStatus::Unchanged
        };
        cards.push(ComponentCard {
            id: card_id.clone(),
            package_id: pkg_id,
            title: d.name.clone(),
            kind: d.kind,
            file_path: d.file_path.clone(),
            line_start: d.start_line,
            line_end: d.end_line,
            signature: d.signature.clone().unwrap_or_else(|| d.qualified_name.clone()),
            ports: vec![
                TypedPort::new(format!("{card_id}-in"), PortSide::In, PortKind::Call, "in", d.start_line),
                TypedPort::new(format!("{card_id}-out"), PortSide::Out, PortKind::Call, "out", d.end_line),
            ],
            effects: Vec::new(),
            diff_status,
            test_status: TestStatus::Untested,
            fan_in: engine.reverse_neighbors(d.nid).len() as u32,
            fan_out: engine.forward_neighbors(d.nid).len() as u32,
            folded_members: 0,
            relevance: 1.0,
            hidden_by_diff: false,
            hidden_by_budget: false,
            rect: None,
        });
        nid_to_card.insert(d.nid, card_id);
    }
    if cards.is_empty() {
        return Err("the index has no symbols; nothing was rendered".to_string());
    }
    if !expr.is_empty() {
        packages_map.retain(|_, pkg| !pkg.card_ids.is_empty());
    }
    let mut flow_card_ids: Vec<String> = flow_nids
        .iter()
        .filter_map(|n| nid_to_card.get(n).cloned())
        .collect();
    flow_card_ids.sort_unstable();

    let mut pills = Vec::new();
    let mut seen_pairs: HashSet<(String, String)> = HashSet::new();
    let mut candidate_edges: Vec<(String, String, NodeId, EdgeKind, u32)> = Vec::new();
    for (&src_nid, src_card) in &nid_to_card {
        for edge in engine.forward_neighbors(src_nid) {
            if edge.kind == EdgeKind::Contains {
                continue;
            }
            if let Some(dst_card) = nid_to_card.get(&edge.peer) {
                if src_card == dst_card {
                    continue;
                }
                candidate_edges.push((
                    src_card.clone(),
                    dst_card.clone(),
                    src_nid,
                    edge.kind,
                    edge.callsite_line,
                ));
            }
        }
    }
    candidate_edges.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| (a.3 as u8).cmp(&(b.3 as u8)))
            .then_with(|| a.4.cmp(&b.4))
    });
    for (src_card, dst_card, src_nid, edge_kind, callsite_line) in candidate_edges {
        if !seen_pairs.insert((src_card.clone(), dst_card.clone())) {
            continue;
        }
        let pill_id = format!("pill-{}-{}", pills.len() + 1, edge_kind.as_str());
        pills.push(BundledCallPill {
            id: pill_id,
            src_card: src_card.clone(),
            dst_card: dst_card.clone(),
            src_port: format!("{src_card}-out"),
            dst_port: format!("{dst_card}-in"),
            port_kind: PortKind::Call,
            edge_count: 1,
            confidence_min: 1.0,
            synthesized_by: None,
            observed: false,
            guard_summary: None,
            diff_status: DiffStatus::Unchanged,
            is_back_edge: false,
            hidden_transitive: false,
            edges: vec![CallEdgeDetail {
                file_path: engine
                    .get_node_detail(src_nid)
                    .map(|d| d.file_path)
                    .unwrap_or_default(),
                line: callsite_line,
                label: edge_kind.as_str().to_string(),
                guard: None,
                confidence: 1.0,
                synthesized_by: None,
                registered_at: None,
                observed: false,
                diff_status: DiffStatus::Unchanged,
            }],
            route: None,
        });
    }

    let boundaries: Vec<DynamicBoundaryCap> = boundaries_raw
        .iter()
        .enumerate()
        .filter_map(|(idx, b)| {
            let parent = nid_to_card.get(&b.at_nid)?;
            Some(DynamicBoundaryCap {
                id: format!("dyn-{idx}"),
                parent_card_id: parent.clone(),
                dispatch_form: b.reason.clone(),
                static_key: None,
                file_path: b.file_path.clone(),
                line: b.line,
                candidates: Vec::new(),
                rect: None,
            })
        })
        .collect();

    let mut graph = VizGraph {
        schema_version: VIZ_SCHEMA_VERSION,
        repo_name,
        mode,
        base_ref: (args.diff_only || mode == VizMode::Diff).then(|| "main".to_string()),
        head_ref: "HEAD".to_string(),
        viewport_budget: DEFAULT_VIEWPORT_BUDGET,
        focus_card_id: focus_nid.map(|n| format!("sym-{}", n.raw())),
        diff_only: args.diff_only || mode == VizMode::Diff,
        show_transitive_shortcuts: false,
        packages: packages_map.into_values().collect(),
        cards,
        pills,
        boundaries,
        stats: VizStats {
            flow_card_ids,
            ..VizStats::default()
        },
    };
    layout_graph(&mut graph);

    // 1. `--out <file.svg|file.html>`
    if let Some(out_path) = &args.out {
        let is_html = out_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("html") || e.eq_ignore_ascii_case("htm"));
        let (content, format_name, digest) = if is_html {
            let html = render_html(&graph, theme);
            let sha = svg_sha256(&html);
            (html, "html", sha)
        } else {
            let svg = render_laid_out_svg(&graph, theme);
            let sha = svg_sha256(&svg);
            (svg, "svg", sha)
        };
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
            }
        }
        fs::write(out_path, content.as_bytes())
            .map_err(|e| format!("failed to write {}: {e}", out_path.display()))?;

        if wants_json(cli) {
            let mut env = PanoEnvelope::new(
                "viz",
                (!expr.is_empty()).then_some(expr),
                opened.repo_root.display().to_string(),
                engine.snapshot_epoch(),
                opened.freshness,
                json!({
                    "format": format_name,
                    "out": out_path.display().to_string(),
                    "bytes": content.len(),
                    "sha256": digest,
                    "cards": graph.cards.len(),
                    "pills": graph.pills.len(),
                    "packages": graph.packages.len(),
                }),
            );
            for w in &opened.warnings {
                env = env.with_warning(w.clone());
            }
            return Ok(emit_json(&env));
        }

        for w in &opened.warnings {
            outln!("WARN: {w}");
        }
        outln!(
            "Rendered {} ({} bytes, sha256={}..., {} cards, {} pills) -> {}",
            format_name,
            content.len(),
            &digest[..12.min(digest.len())],
            graph.cards.len(),
            graph.pills.len(),
            out_path.display()
        );
        return Ok(ExitCode::SUCCESS);
    }

    // 2. `--serve` (zero-`tokio` ephemeral `127.0.0.1:0` live sync)
    if args.serve {
        let server = BrowserSyncServer::start(graph, theme).map_err(|e| e.to_string())?;
        outln!("Panograph live visual server listening at: {}", server.url());
        outln!("Press Ctrl-C to stop.");
        loop {
            std::thread::sleep(Duration::from_millis(250));
            if server.try_recv_intent().is_ok() {
                // Keep draining browser intents while live server is open.
            }
        }
    }

    // 3. `--inline`
    if args.inline {
        let preview = render_terminal_preview(
            &graph,
            TerminalRenderOptions {
                theme,
                ..TerminalRenderOptions::default()
            },
        );
        if wants_json(cli) {
            let mut env = PanoEnvelope::new(
                "viz",
                (!expr.is_empty()).then_some(expr),
                opened.repo_root.display().to_string(),
                engine.snapshot_epoch(),
                opened.freshness,
                json!({
                    "format": "inline",
                    "bytes": preview.len(),
                    "cards": graph.cards.len(),
                    "pills": graph.pills.len(),
                    "preview": preview,
                }),
            );
            for w in &opened.warnings {
                env = env.with_warning(w.clone());
            }
            return Ok(emit_json(&env));
        }
        for w in &opened.warnings {
            outln!("WARN: {w}");
        }
        out!("{preview}");
        if !preview.ends_with('\n') {
            outln!();
        }
        return Ok(ExitCode::SUCCESS);
    }

    // 4. Default: JSON IR when `--json`, inline preview on TTY, raw SVG when piped.
    if wants_json(cli) {
        let mut env = PanoEnvelope::new(
            "viz",
            (!expr.is_empty()).then_some(expr),
            opened.repo_root.display().to_string(),
            engine.snapshot_epoch(),
            opened.freshness,
            graph,
        );
        for w in &opened.warnings {
            env = env.with_warning(w.clone());
        }
        return Ok(emit_json(&env));
    }
    if std::io::stdout().is_terminal() {
        for w in &opened.warnings {
            outln!("WARN: {w}");
        }
        let preview = render_terminal_preview(
            &graph,
            TerminalRenderOptions {
                theme,
                ..TerminalRenderOptions::default()
            },
        );
        out!("{preview}");
        if !preview.ends_with('\n') {
            outln!();
        }
    } else {
        for w in &opened.warnings {
            eprintln!("WARN: {w}");
        }
        let svg = render_laid_out_svg(&graph, theme);
        out!("{svg}");
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(feature = "viz"))]
pub fn run_viz(_cli: &Cli, _args: &VizArgs) -> Result<ExitCode, String> {
    Err("`pano viz` was built without the `viz` feature".to_string())
}

// =============================================================================
// 6. `pano tui` & Bare-TTY Entrypoint
// =============================================================================

#[cfg(feature = "tui")]
pub fn run_tui(cli: &Cli, args: &TuiArgs) -> Result<ExitCode, String> {
    use pano_tui::{ActiveView, KeymapMode, TuiOptions, TuiTheme};

    if !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
        return Err("`pano tui` needs a terminal; in a pipe or a script, use `pano find` or `pano map`".into());
    }

    let cwd = resolve_cwd(cli)?;
    let discovery = discover_repo(&cwd).map_err(|e| e.to_string())?;
    let initial_view = match args.view {
        1 => ActiveView::ExploreMap,
        2 => ActiveView::FlowBlast,
        3 => ActiveView::DiffSubtraction,
        4 => ActiveView::Contracts,
        5 => ActiveView::Hygiene,
        6 => ActiveView::AgentBasket,
        _ => ActiveView::ExploreMap,
    };
    let theme = match args.theme {
        CliTuiTheme::Dark => Some(TuiTheme::DarkPaper),
        CliTuiTheme::Light => Some(TuiTheme::LightPaper),
        CliTuiTheme::Auto => None,
    };
    let keymap = match args.keymap {
        CliKeymap::Vim => KeymapMode::Vim,
        CliKeymap::Cua => KeymapMode::Cua,
    };
    let query = args.query.join(" ").trim().to_string();

    let opts = TuiOptions {
        initial_view: if args.diff {
            ActiveView::DiffSubtraction
        } else {
            initial_view
        },
        initial_query: (!query.is_empty()).then_some(query),
        diff_mode: args.diff,
        theme,
        keymap,
        ..TuiOptions::default()
    };

    pano_tui::run_tui(discovery.root(), opts).map_err(|e| e.to_string())?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(feature = "tui"))]
pub fn run_tui(_cli: &Cli, _args: &TuiArgs) -> Result<ExitCode, String> {
    Err("`pano tui` was built without the `tui` feature".to_string())
}

#[cfg(feature = "tui")]
pub fn run_bare_tui(cli: &Cli) -> Result<ExitCode, String> {
    let cwd = resolve_cwd(cli)?;
    let discovery = discover_repo(&cwd).map_err(|e| e.to_string())?;
    pano_tui::run_tui(discovery.root(), pano_tui::TuiOptions::default())
        .map_err(|e| e.to_string())?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(feature = "tui"))]
pub fn run_bare_tui(_cli: &Cli) -> Result<ExitCode, String> {
    Err("`pano` was built without the `tui` feature".to_string())
}

// =============================================================================
// 7. `pano mcp` (SOLE tokio current_thread entrypoint #1)
// =============================================================================

#[cfg(feature = "mcp")]
pub fn run_mcp(cli: &Cli, args: &McpArgs) -> Result<ExitCode, String> {
    let cwd = resolve_cwd(cli)?;
    let discovery = discover_repo(&cwd).map_err(|e| e.to_string())?;
    let env_overrides = load_env_overrides().map_err(|e| e.to_string())?;
    let cli_overrides = build_cli_overrides(cli);
    let loaded = load_effective_config(Some(discovery.root()), &env_overrides, &cli_overrides)
        .map_err(|e| e.to_string())?;

    let use_sse = args.sse
        || args.transport == Some(CliMcpTransport::Sse)
        || (args.transport.is_none() && loaded.effective.mcp.transport == McpTransport::Sse);

    let state = Arc::new(pano_mcp::McpServerState::new(pano_mcp::McpServerOptions {
        default_repo_root: Some(discovery.root().to_path_buf()),
        max_repos: loaded.effective.daemon.max_repos,
        auto_sync: true,
        effective_config: loaded.effective.clone(),
    }));

    if use_sse {
        let listen_addr = args
            .listen
            .clone()
            .unwrap_or_else(|| loaded.effective.mcp.sse_listen.clone());
        let token = resolve_remote_token(cli, loaded.effective.remote.token_env.as_deref());
        let http_cfg = pano_mcp::HttpServerConfig {
            listen_addr,
            allow_remote: args.allow_remote,
            token,
            port_file: args.port_file.clone(),
            snapshot_store_dir: args.snapshot_dir.clone(),
            ..pano_mcp::HttpServerConfig::default()
        };
        pano_mcp::run_current_thread(pano_mcp::serve_http(state, http_cfg))
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
    } else {
        pano_mcp::run_stdio_blocking(state).map_err(|e| e.to_string())?;
    }

    Ok(ExitCode::SUCCESS)
}

#[cfg(not(feature = "mcp"))]
pub fn run_mcp(_cli: &Cli, _args: &McpArgs) -> Result<ExitCode, String> {
    Err("`pano mcp` was built without the `mcp` feature".to_string())
}

// =============================================================================
// 8. `pano daemon <start|stop|status|restart|install>`
// =============================================================================

#[cfg(feature = "mcp")]
pub fn run_daemon(cli: &Cli, args: &DaemonArgs) -> Result<ExitCode, String> {
    let runtime_dir = args
        .runtime_dir
        .clone()
        .unwrap_or_else(pano_mcp::default_runtime_dir);

    match args.action {
        DaemonAction::Status => {
            // Strictly synchronous status read — zero `tokio`, zero IPC!
            let status = pano_mcp::read_daemon_status(&runtime_dir).map_err(|e| e.to_string())?;
            if wants_json(cli) {
                let env = PanoEnvelope::new(
                    "daemon",
                    Some("status".to_string()),
                    runtime_dir.display().to_string(),
                    0,
                    Freshness {
                        mode: FreshnessMode::Fresh,
                        sync_ms: 0.0,
                        dirty_files_synced: 0,
                        read_only: true,
                        legacy_compat: false,
                        worktree_overlay: false,
                    },
                    json!({
                        "running": status.is_some(),
                        "runtime_dir": runtime_dir.display().to_string(),
                        "status": status,
                    }),
                );
                return Ok(emit_json(&env));
            }
            match status {
                Some(st) => {
                    outln!("Panograph daemon: warm (pid={})", st.pid);
                    outln!("  runtime:   {}", runtime_dir.display());
                    outln!("  mode:      {:?}", st.mode);
                    outln!("  idle_ttl:  {}s", st.idle_ttl_secs);
                    if let Some(sse) = &st.mcp_sse_addr {
                        outln!("  mcp_sse:   http://{sse}");
                    }
                    outln!("  repos:     {}", st.repos.len());
                }
                None => {
                    outln!("Panograph daemon: off (not running)");
                    outln!("  runtime: {}", runtime_dir.display());
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        DaemonAction::Install => run_daemon_install(cli, args, &runtime_dir),
        DaemonAction::Stop => {
            let stopped = pano_mcp::run_current_thread(pano_mcp::stop_daemon(&runtime_dir))
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            if wants_json(cli) {
                let env = PanoEnvelope::new(
                    "daemon",
                    Some("stop".to_string()),
                    runtime_dir.display().to_string(),
                    0,
                    Freshness {
                        mode: FreshnessMode::Fresh,
                        sync_ms: 0.0,
                        dirty_files_synced: 0,
                        read_only: false,
                        legacy_compat: false,
                        worktree_overlay: false,
                    },
                    json!({ "stopped": stopped }),
                );
                return Ok(emit_json(&env));
            }
            if stopped {
                outln!("Panograph daemon stopped.");
            } else {
                outln!("Panograph daemon was not running.");
            }
            Ok(ExitCode::SUCCESS)
        }
        DaemonAction::Start | DaemonAction::Restart => {
            let cwd = resolve_cwd(cli)?;
            let discovery = discover_repo(&cwd).map_err(|e| e.to_string())?;
            let env_overrides = load_env_overrides().map_err(|e| e.to_string())?;
            let cli_overrides = build_cli_overrides(cli);
            let loaded =
                load_effective_config(Some(discovery.root()), &env_overrides, &cli_overrides)
                    .map_err(|e| e.to_string())?;

            // Hard opt-out check BEFORE initializing `tokio` runtime!
            if let Some(reason) = loaded.effective.daemon_opt_out_reason {
                match reason {
                    pano_core::DaemonOptOutReason::CliNoDaemon => {
                        return Err(
                            "daemon is disabled (blocked by --no-daemon hard opt-out)".to_string(),
                        );
                    }
                    pano_core::DaemonOptOutReason::EnvPanoDaemonOff => {
                        return Err(
                            "daemon is disabled (blocked by PANO_DAEMON=0/off hard opt-out)"
                                .to_string(),
                        );
                    }
                    pano_core::DaemonOptOutReason::UserGlobalOff => {
                        // Explicit `pano daemon start` is allowed when user-global is default off,
                        // unless `--no-daemon` or `PANO_DAEMON=0` is active.
                    }
                }
            }

            let mcp_sse = args.mcp_sse.as_ref().map(|addr| pano_mcp::HttpServerConfig {
                listen_addr: addr.clone(),
                allow_remote: false,
                token: resolve_remote_token(cli, loaded.effective.remote.token_env.as_deref()),
                ..pano_mcp::HttpServerConfig::default()
            });

            let daemon_opts = pano_mcp::DaemonOptions {
                effective_config: loaded.effective.clone(),
                repos: vec![discovery.root().to_path_buf()],
                runtime_dir: Some(runtime_dir.clone()),
                idle_ttl_override: args.idle_ttl.map(Duration::from_secs),
                mcp_sse,
                explicit_start: true,
                ..pano_mcp::DaemonOptions::default()
            };

            let is_restart = matches!(args.action, DaemonAction::Restart);
            pano_mcp::run_current_thread(async move {
                if is_restart {
                    let _ = pano_mcp::stop_daemon(&runtime_dir).await;
                }
                let handle = pano_mcp::start_daemon(daemon_opts).await?;
                eprintln!(
                    "Panograph daemon started (runtime: {})",
                    handle.runtime_dir().display()
                );
                if let Some(addr) = handle.mcp_sse_addr() {
                    eprintln!("  mcp_sse: http://{addr}");
                }
                handle.wait_until_exit_or_signal().await;
                Ok::<(), pano_mcp::McpError>(())
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;

            Ok(ExitCode::SUCCESS)
        }
    }
}

#[cfg(feature = "mcp")]
fn run_daemon_install(
    cli: &Cli,
    args: &DaemonArgs,
    runtime_dir: &Path,
) -> Result<ExitCode, String> {
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "pano".to_string());

    let (platform, unit_name, content) = if cfg!(target_os = "macos") {
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>dev.panograph.daemon</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
    <string>{exe}</string>\n\
    <string>daemon</string>\n\
    <string>start</string>\n\
    <string>--runtime-dir</string>\n\
    <string>{}</string>\n\
  </array>\n\
  <key>RunAtLoad</key>\n\
  <true/>\n\
  <key>KeepAlive</key>\n\
  <false/>\n\
</dict>\n\
</plist>\n",
            runtime_dir.display()
        );
        ("launchd", "dev.panograph.daemon.plist", plist)
    } else {
        let unit = format!(
            "[Unit]\n\
Description=Panograph opt-in background pre-warmer daemon\n\
\n\
[Service]\n\
ExecStart={exe} daemon start --runtime-dir {}\n\
Restart=on-failure\n\
\n\
[Install]\n\
WantedBy=default.target\n",
            runtime_dir.display()
        );
        ("systemd-user", "panograph-daemon.service", unit)
    };

    if let Some(out) = &args.out {
        if let Some(parent) = out.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
            }
        }
        fs::write(out, &content)
            .map_err(|e| format!("failed to write {}: {e}", out.display()))?;
    }

    if wants_json(cli) {
        let env = PanoEnvelope::new(
            "daemon",
            Some("install".to_string()),
            runtime_dir.display().to_string(),
            0,
            Freshness {
                mode: FreshnessMode::Fresh,
                sync_ms: 0.0,
                dirty_files_synced: 0,
                read_only: args.out.is_none(),
                legacy_compat: false,
                worktree_overlay: false,
            },
            json!({
                "platform": platform,
                "unit_name": unit_name,
                "written_to": args.out.as_ref().map(|p| p.display().to_string()),
                "content": content,
            }),
        );
        return Ok(emit_json(&env));
    }

    if let Some(out) = &args.out {
        outln!("Wrote user-managed {platform} unit ({unit_name}) -> {}", out.display());
    } else {
        out!("{content}");
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(feature = "mcp"))]
pub fn run_daemon(_cli: &Cli, _args: &DaemonArgs) -> Result<ExitCode, String> {
    Err("`pano daemon` was built without the `mcp` feature".to_string())
}
