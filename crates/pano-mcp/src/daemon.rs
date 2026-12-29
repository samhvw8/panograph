//! Opt-in standing background pre-warmer (`pano daemon`) with debounced `notify`
//! watching, live ignore-file reconciliation, idle TTL auto-exit, optional `--mcp-sse`
//! listener, and optional Unix socket multiplexer (`pano-mcp::daemon`).
//!
//! Hard opt-out precedence invariant:
//! `--no-daemon`, `PANO_DAEMON=0`/`off`, or `daemon.mode = "off"` ALWAYS keep the
//! daemon disabled (zero standing processes, zero idle RAM).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use pano_core::{
    CliOverrides, DaemonMode, DaemonOptOutReason, EffectiveConfig, EnvOverrides,
};
use pano_query::load_effective_config;
use pano_resolve::{SyncMode, SyncOptions, sync_project};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};

use crate::http_sse::{
    HttpServerConfig, HttpServerHandle, IndexReadyEvent, bind_http_server,
};
use crate::protocol::{McpServerOptions, McpServerState, validate_project_path_safety};
use crate::{McpError, McpResult};

/// Default filesystem event debounce window (`150 ms`).
pub const DEFAULT_DEBOUNCE_MS: u64 = 150;

/// Options controlling [`start_daemon`].
#[derive(Debug, Clone)]
pub struct DaemonOptions {
    /// Effective configuration governing `mode`, `idle_ttl_secs`, `max_repos`, and `[ignore]`.
    pub effective_config: EffectiveConfig,
    /// Initial repository roots to watch (capped at `effective_config.daemon.max_repos`).
    pub repos: Vec<PathBuf>,
    /// Directory for `daemon.pid`, `status.json`, and `daemon.sock` (defaults to `$XDG_RUNTIME_DIR/panograph`).
    pub runtime_dir: Option<PathBuf>,
    /// Debounce interval coalescing burst file writes before calling `sync_project`.
    pub debounce: Duration,
    /// Optional override of `effective_config.daemon.idle_ttl_secs` (useful in tests).
    pub idle_ttl_override: Option<Duration>,
    /// Optional `--mcp-sse` HTTP server sharing the exact same `McpServerState` & watcher.
    pub mcp_sse: Option<HttpServerConfig>,
    /// Whether to expose the optional Unix domain socket multiplexer (`daemon.sock`).
    pub enable_unix_socket: bool,
    /// Explicit CLI start (`pano daemon start`) allows starting when `mode == Off` ONLY IF
    /// no hard opt-out (`--no-daemon` or `PANO_DAEMON=0`) is active.
    pub explicit_start: bool,
}

impl Default for DaemonOptions {
    fn default() -> Self {
        let effective_config = EffectiveConfig::resolve(
            &pano_core::UserConfig::default(),
            None,
            &EnvOverrides::default(),
            &CliOverrides::default(),
        )
        .expect("default EffectiveConfig must resolve");
        Self {
            effective_config,
            repos: Vec::new(),
            runtime_dir: None,
            debounce: Duration::from_millis(DEFAULT_DEBOUNCE_MS),
            idle_ttl_override: None,
            mcp_sse: None,
            enable_unix_socket: true,
            explicit_start: false,
        }
    }
}

/// Per-repository sync counters tracked by the running daemon.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DaemonRepoStatus {
    pub repo_root: String,
    pub epoch: u64,
    pub delta_seq: u32,
    pub sync_count: u64,
    pub last_ignore_reconciled: bool,
}

/// Read-only status metadata persisted atomically to `<runtime_dir>/status.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DaemonStatus {
    pub pid: u32,
    pub mode: DaemonMode,
    pub started_unix_secs: u64,
    pub max_repos: usize,
    pub idle_ttl_secs: u64,
    pub socket_path: Option<String>,
    pub mcp_sse_addr: Option<String>,
    pub repos: Vec<DaemonRepoStatus>,
}

/// Running daemon handle returned by [`start_daemon`].
pub struct DaemonHandle {
    runtime_dir: PathBuf,
    socket_path: Option<PathBuf>,
    mcp_sse_addr: Option<SocketAddr>,
    mcp_state: Arc<McpServerState>,
    shutdown_tx: watch::Sender<bool>,
    join_handle: tokio::task::JoinHandle<()>,
}

impl DaemonHandle {
    #[must_use]
    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }

    #[must_use]
    pub fn socket_path(&self) -> Option<&Path> {
        self.socket_path.as_deref()
    }

    #[must_use]
    pub const fn mcp_sse_addr(&self) -> Option<SocketAddr> {
        self.mcp_sse_addr
    }

    #[must_use]
    pub fn mcp_state(&self) -> &Arc<McpServerState> {
        &self.mcp_state
    }

    /// True if the daemon background loop has already exited (e.g. after `idle_ttl_secs`).
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.join_handle.is_finished()
    }

    /// Trigger graceful shutdown, stop watcher + SSE + Unix socket, and remove metadata files.
    pub async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }

    /// Wait until either the daemon exits on its own (idle TTL / `stop` IPC) or `SIGINT`/`SIGTERM`
    /// arrives, then drain cleanly and remove runtime metadata files.
    pub async fn wait_until_exit_or_signal(mut self) {
        #[cfg(unix)]
        let sig_fut = async {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
        };
        #[cfg(not(unix))]
        let sig_fut = async {
            let _ = tokio::signal::ctrl_c().await;
        };

        tokio::select! {
            _ = &mut self.join_handle => {}
            _ = sig_fut => {
                let _ = self.shutdown_tx.send(true);
                let _ = self.join_handle.await;
            }
        }
    }
}

/// Resolve default runtime directory (`$XDG_RUNTIME_DIR/panograph`, falling back to
/// `$HOME/.cache/panograph/run` or system temp dir).
#[must_use]
pub fn default_runtime_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("panograph");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join(".cache/panograph/run");
        }
    }
    std::env::temp_dir().join("panograph-run")
}

/// Read persisted daemon status metadata from `<runtime_dir>/status.json`.
pub fn read_daemon_status(runtime_dir: &Path) -> McpResult<Option<DaemonStatus>> {
    let status_path = runtime_dir.join("status.json");
    if !status_path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&status_path)?;
    let status: DaemonStatus = serde_json::from_str(&raw)?;
    Ok(Some(status))
}

/// Stop a running daemon via its Unix socket control channel (`daemon.sock`),
/// cleaning up stale metadata if the socket is absent.
pub async fn stop_daemon(runtime_dir: &Path) -> McpResult<bool> {
    #[cfg(unix)]
    {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixStream;

        let sock_path = runtime_dir.join("daemon.sock");
        if sock_path.exists() {
            if let Ok(stream) = UnixStream::connect(&sock_path).await {
                let (reader, mut writer) = stream.into_split();
                let _ = writer.write_all(b"{\"pano_daemon\":\"stop\"}\n").await;
                let _ = writer.flush().await;
                let mut line = String::new();
                let mut br = BufReader::new(reader);
                let _ = tokio::time::timeout(Duration::from_secs(2), br.read_line(&mut line)).await;
                return Ok(true);
            }
            // Socket exists but nobody is listening: stale cleanup.
            let _ = fs::remove_file(&sock_path);
        }
    }

    let pid_path = runtime_dir.join("daemon.pid");
    let status_path = runtime_dir.join("status.json");
    let had_meta = pid_path.exists() || status_path.exists();
    let _ = fs::remove_file(&pid_path);
    let _ = fs::remove_file(&status_path);
    Ok(had_meta)
}

/// Start the opt-in standing background pre-warmer with debounced `notify` watching,
/// live ignore-file reload, optional `--mcp-sse`, and optional Unix socket multiplexer.
pub async fn start_daemon(opts: DaemonOptions) -> McpResult<DaemonHandle> {
    enforce_daemon_opt_out(&opts.effective_config, opts.explicit_start)?;

    let runtime_dir = opts.runtime_dir.clone().unwrap_or_else(default_runtime_dir);
    fs::create_dir_all(&runtime_dir)?;

    let max_repos = opts.effective_config.daemon.max_repos.max(1);
    let effective_mode = if opts.explicit_start && opts.effective_config.daemon.mode == DaemonMode::Off {
        DaemonMode::On
    } else {
        opts.effective_config.daemon.mode
    };
    let idle_ttl = opts
        .idle_ttl_override
        .unwrap_or_else(|| Duration::from_secs(opts.effective_config.daemon.idle_ttl_secs));

    let mut initial_repos: Vec<PathBuf> = Vec::new();
    for repo in opts.repos.iter().take(max_repos) {
        let canon = fs::canonicalize(repo).unwrap_or_else(|_| repo.clone());
        if !initial_repos.contains(&canon) {
            initial_repos.push(canon);
        }
    }

    let mcp_state = Arc::new(McpServerState::new(McpServerOptions {
        default_repo_root: initial_repos.first().cloned(),
        max_repos,
        auto_sync: false, // daemon owns syncing via notify watcher + flock
        effective_config: opts.effective_config.clone(),
    }));

    // Optional shared `--mcp-sse` HTTP server sharing the exact same `McpServerState`.
    let http_handle: Option<HttpServerHandle> = if let Some(http_cfg) = opts.mcp_sse.clone() {
        Some(bind_http_server(Arc::clone(&mcp_state), http_cfg).await?)
    } else {
        None
    };
    let mcp_sse_addr = http_handle.as_ref().map(HttpServerHandle::local_addr);
    let http_app_state = http_handle.as_ref().map(|h| Arc::clone(h.app_state()));

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let (fs_tx, mut fs_rx) = mpsc::unbounded_channel::<PathBuf>();

    let global_ignore_path = expand_tilde_path(&opts.effective_config.ignore.global_file);
    let project_ignore_name = opts.effective_config.ignore.project_file.clone();

    let mut watcher = create_watcher(fs_tx)?;

    let shared_repos: Arc<Mutex<HashMap<PathBuf, DaemonRepoStatus>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut watched_global_dirs: HashSet<PathBuf> = HashSet::new();

    for repo in &initial_repos {
        watch_repo_dir(&mut watcher, repo)?;
        let mut guard = shared_repos.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(
            repo.clone(),
            DaemonRepoStatus {
                repo_root: repo.display().to_string(),
                epoch: 0,
                delta_seq: 0,
                sync_count: 0,
                last_ignore_reconciled: false,
            },
        );
    }

    if let Some(ref global_file) = global_ignore_path {
        if let Some(parent) = global_file.parent() {
            if parent.is_dir() && watched_global_dirs.insert(parent.to_path_buf()) {
                let _ = watcher.watch(parent, RecursiveMode::NonRecursive);
            }
        }
    }

    let started_unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // Optional Unix domain socket multiplexer (`<runtime_dir>/daemon.sock`).
    #[cfg(unix)]
    let (socket_path, unix_listener) = if opts.enable_unix_socket {
        let sp = runtime_dir.join("daemon.sock");
        let _ = fs::remove_file(&sp);
        let listener = tokio::net::UnixListener::bind(&sp)?;
        (Some(sp), Some(listener))
    } else {
        (None, None)
    };
    #[cfg(not(unix))]
    let socket_path: Option<PathBuf> = None;

    let build_status = move |repos_map: &Arc<Mutex<HashMap<PathBuf, DaemonRepoStatus>>>,
                             sock: &Option<PathBuf>,
                             sse: Option<SocketAddr>|
     -> DaemonStatus {
        let mut repos: Vec<DaemonRepoStatus> = repos_map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        repos.sort_by(|a, b| a.repo_root.cmp(&b.repo_root));
        DaemonStatus {
            pid: std::process::id(),
            mode: effective_mode,
            started_unix_secs,
            max_repos,
            idle_ttl_secs: idle_ttl.as_secs(),
            socket_path: sock.as_ref().map(|p| p.display().to_string()),
            mcp_sse_addr: sse.map(|a| a.to_string()),
            repos,
        }
    };

    write_pid_and_status(
        &runtime_dir,
        &build_status(&shared_repos, &socket_path, mcp_sse_addr),
    )?;

    let (watch_cmd_tx, mut watch_cmd_rx) = mpsc::unbounded_channel::<PathBuf>();
    let (activity_tx, mut activity_rx) = mpsc::unbounded_channel::<()>();

    // Spawn Unix socket accept loop if enabled.
    #[cfg(unix)]
    let unix_task = if let Some(listener) = unix_listener {
        let sock_mcp = Arc::clone(&mcp_state);
        let sock_repos = Arc::clone(&shared_repos);
        let sock_shutdown_tx = shutdown_tx.clone();
        let mut sock_shutdown_rx = shutdown_tx.subscribe();
        let sock_path_clone = socket_path.clone();
        let sock_watch_tx = watch_cmd_tx.clone();
        let sock_activity_tx = activity_tx.clone();
        Some(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = async { let _ = sock_shutdown_rx.wait_for(|&v| v).await; } => break,
                    accept = listener.accept() => {
                        let Ok((stream, _)) = accept else {
                            break;
                        };
                        let _ = sock_activity_tx.send(());
                        let mcp = Arc::clone(&sock_mcp);
                        let repos = Arc::clone(&sock_repos);
                        let stx = sock_shutdown_tx.clone();
                        let wtx = sock_watch_tx.clone();
                        let atx = sock_activity_tx.clone();
                        let sp = sock_path_clone.clone();
                        tokio::spawn(async move {
                            handle_unix_client(
                                stream,
                                mcp,
                                repos,
                                effective_mode,
                                started_unix_secs,
                                max_repos,
                                idle_ttl.as_secs(),
                                sp,
                                mcp_sse_addr,
                                stx,
                                wtx,
                                atx,
                            )
                            .await;
                        });
                    }
                }
            }
        }))
    } else {
        None
    };

    let runtime_dir_task = runtime_dir.clone();
    let socket_path_task = socket_path.clone();
    let mcp_state_task = Arc::clone(&mcp_state);
    let base_config = opts.effective_config.clone();
    let debounce = opts.debounce;

    let join_handle = tokio::spawn(async move {
        // Keep `watcher` alive for the lifetime of the daemon task.
        let mut watcher = watcher;
        let mut pending_repos: HashMap<PathBuf, Instant> = HashMap::new();
        let mut last_activity = Instant::now();
        let tick_ms = (debounce.as_millis() as u64).clamp(25, 250) / 2;
        let mut interval = tokio::time::interval(Duration::from_millis(tick_ms.max(20)));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = async { let _ = shutdown_rx.wait_for(|&v| v).await; } => {
                    break;
                }
                Some(new_repo) = watch_cmd_rx.recv() => {
                    last_activity = Instant::now();
                    let canon = fs::canonicalize(&new_repo).unwrap_or(new_repo);
                    let mut guard = shared_repos.lock().unwrap_or_else(|e| e.into_inner());
                    if !guard.contains_key(&canon)
                        && guard.len() < max_repos
                        && watch_repo_dir(&mut watcher, &canon).is_ok()
                    {
                        guard.insert(
                            canon.clone(),
                            DaemonRepoStatus {
                                repo_root: canon.display().to_string(),
                                epoch: 0,
                                delta_seq: 0,
                                sync_count: 0,
                                last_ignore_reconciled: false,
                            },
                        );
                        drop(guard);
                        let _ = write_pid_and_status(
                            &runtime_dir_task,
                            &build_status(&shared_repos, &socket_path_task, mcp_sse_addr),
                        );
                    }
                }
                Some(()) = activity_rx.recv() => {
                    last_activity = Instant::now();
                }
                Some(changed_path) = fs_rx.recv() => {
                    let matched = match_changed_path(
                        &changed_path,
                        &shared_repos,
                        global_ignore_path.as_deref(),
                        &project_ignore_name,
                    );
                    if !matched.is_empty() {
                        last_activity = Instant::now();
                        let now = Instant::now();
                        for r in matched {
                            pending_repos.insert(r, now);
                        }
                    }
                }
                _ = interval.tick() => {
                    // Flush debounced repos whose quiet window has elapsed.
                    let now = Instant::now();
                    let due: Vec<PathBuf> = pending_repos
                        .iter()
                        .filter(|(_, ts)| now.duration_since(**ts) >= debounce)
                        .map(|(p, _)| p.clone())
                        .collect();

                    for repo in due {
                        pending_repos.remove(&repo);
                        let repo_for_sync = repo.clone();
                        let cfg_fallback = base_config.clone();
                        let sync_res = tokio::task::spawn_blocking(move || {
                            let pano_manifest = repo_for_sync.join(".panograph/current.manifest");
                            let pano_db = repo_for_sync.join(".panograph/panograph.db");
                            if !pano_manifest.is_file() || !pano_db.is_file() {
                                return Ok(None);
                            }
                            let eff = load_effective_config(
                                Some(&repo_for_sync),
                                &EnvOverrides::default(),
                                &CliOverrides::default(),
                            )
                            .map(|l| l.effective)
                            .unwrap_or(cfg_fallback);
                            sync_project(&repo_for_sync, &eff, &SyncOptions::default()).map(Some)
                        })
                        .await;

                        if let Ok(Ok(Some(report))) = sync_res {
                            if matches!(
                                report.mode,
                                SyncMode::IncrementalDelta | SyncMode::Compacted
                            ) || report.ignore_fingerprint_changed
                            {
                                last_activity = Instant::now();
                                mcp_state_task.invalidate_repo(&repo);
                                {
                                    let mut guard = shared_repos
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    if let Some(st) = guard.get_mut(&repo) {
                                        st.epoch = report.epoch;
                                        st.delta_seq = report.delta_seq;
                                        st.sync_count += 1;
                                        st.last_ignore_reconciled = report.ignore_fingerprint_changed;
                                    }
                                }
                                let _ = write_pid_and_status(
                                    &runtime_dir_task,
                                    &build_status(&shared_repos, &socket_path_task, mcp_sse_addr),
                                );
                                if let Some(ref app) = http_app_state {
                                    let repo_name = repo
                                        .file_name()
                                        .and_then(|s| s.to_str())
                                        .unwrap_or("repo")
                                        .to_string();
                                    app.publish_index_ready(&IndexReadyEvent {
                                        event: "index_ready".to_string(),
                                        repo: repo_name,
                                        commit: format!("delta-{}", report.delta_seq),
                                        epoch: report.epoch,
                                        content_hash: String::new(),
                                        bytes: report.delta_bytes as u64,
                                    });
                                }
                            }
                        }
                    }

                    // Enforce `idle_ttl_secs` auto-exit in `DaemonMode::Auto`.
                    if effective_mode == DaemonMode::Auto
                        && pending_repos.is_empty()
                        && last_activity.elapsed() >= idle_ttl
                    {
                        break;
                    }
                }
            }
        }

        drop(watcher);
        if let Some(h) = http_handle {
            h.shutdown().await;
        }
        #[cfg(unix)]
        if let Some(t) = unix_task {
            t.abort();
            let _ = t.await;
        }
        cleanup_runtime_files(&runtime_dir_task, socket_path_task.as_deref());
    });

    Ok(DaemonHandle {
        runtime_dir,
        socket_path,
        mcp_sse_addr,
        mcp_state,
        shutdown_tx,
        join_handle,
    })
}

fn enforce_daemon_opt_out(config: &EffectiveConfig, explicit_start: bool) -> McpResult<()> {
    match config.daemon_opt_out_reason {
        Some(reason @ DaemonOptOutReason::CliNoDaemon) => {
            return Err(McpError::DaemonDisabled {
                reason: "blocked by --no-daemon hard opt-out".to_string(),
                opt_out: Some(reason),
            });
        }
        Some(reason @ DaemonOptOutReason::EnvPanoDaemonOff) => {
            return Err(McpError::DaemonDisabled {
                reason: "blocked by PANO_DAEMON=0/off hard opt-out".to_string(),
                opt_out: Some(reason),
            });
        }
        Some(reason @ DaemonOptOutReason::UserGlobalOff) if !explicit_start => {
            return Err(McpError::DaemonDisabled {
                reason: "user-global [daemon] mode = \"off\" (use `pano daemon start` or set mode = \"auto\"|\"on\")".to_string(),
                opt_out: Some(reason),
            });
        }
        _ => {}
    }

    if config.daemon.mode == DaemonMode::Off && !explicit_start {
        return Err(McpError::DaemonDisabled {
            reason: "daemon.mode = \"off\"".to_string(),
            opt_out: config.daemon_opt_out_reason,
        });
    }
    Ok(())
}

fn create_watcher(tx: mpsc::UnboundedSender<PathBuf>) -> McpResult<RecommendedWatcher> {
    notify::recommended_watcher(move |res: notify::Result<Event>| {
        let Ok(ev) = res else {
            return;
        };
        if matches!(
            ev.kind,
            EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_) | EventKind::Any
        ) {
            for p in ev.paths {
                let _ = tx.send(p);
            }
        }
    })
    .map_err(|err| McpError::Watcher(err.to_string()))
}

fn watch_repo_dir(watcher: &mut RecommendedWatcher, repo_root: &Path) -> McpResult<()> {
    watcher
        .watch(repo_root, RecursiveMode::Recursive)
        .map_err(|err| McpError::Watcher(format!("watch '{}': {err}", repo_root.display())))
}

/// Filter filesystem events so `.panograph/` delta writes NEVER cause an infinite self-sync loop,
/// while `.panograph/config.toml`, `.panographignore`, `.codegraphignore`, `.gitignore`, and the
/// user-global ignore file ALWAYS trigger live reconciliation!
fn match_changed_path(
    changed: &Path,
    repos: &Arc<Mutex<HashMap<PathBuf, DaemonRepoStatus>>>,
    global_ignore: Option<&Path>,
    project_ignore_name: &str,
) -> Vec<PathBuf> {
    let all_repos: Vec<PathBuf> = repos
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .keys()
        .cloned()
        .collect();

    // User-global ignore file edit reconciles EVERY watched repo!
    if let Some(gi) = global_ignore {
        let canon_changed = fs::canonicalize(changed).unwrap_or_else(|_| changed.to_path_buf());
        let canon_gi = fs::canonicalize(gi).unwrap_or_else(|_| gi.to_path_buf());
        if canon_changed == canon_gi || changed == gi {
            return all_repos;
        }
    }

    let mut matched = Vec::new();
    for repo in all_repos {
        let Ok(rel) = changed.strip_prefix(&repo) else {
            continue;
        };
        if is_relevant_repo_path(rel, project_ignore_name) {
            matched.push(repo);
        }
    }
    matched
}

fn is_relevant_repo_path(rel: &Path, project_ignore_name: &str) -> bool {
    let mut has_any = false;
    let comps: Vec<std::borrow::Cow<'_, str>> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect();
    if comps.is_empty() {
        return false;
    }

    // Check EVERY path component so nested `repo-a/.git/index.lock`, `repo-a/target/...`,
    // `repo-a/node_modules/...`, and nested `repo-a/.panograph/...` never trigger sync storms.
    for (idx, comp) in comps.iter().enumerate() {
        has_any = true;
        if comp == ".panograph" {
            // Allow root or nested `.panograph/config.toml`, `config.local.toml`, and `frameworks/**`.
            let tail = &comps[idx + 1..];
            return matches!(tail, [f] if f == "config.toml" || f == "config.local.toml")
                || tail.first().is_some_and(|f| f == "frameworks");
        }
        if matches!(
            comp.as_ref(),
            ".git" | ".codegraph" | "target" | "node_modules" | ".venv" | "__pycache__"
        ) {
            return false;
        }
    }
    if !has_any {
        return false;
    }

    // Explicitly allow ignore files at root or any nested directory.
    if let Some(name) = rel.file_name().and_then(|s| s.to_str()) {
        if name == project_ignore_name
            || name == ".panographignore"
            || name == ".codegraphignore"
            || name == ".gitignore"
        {
            return true;
        }
    }

    // Skip atomic temp files generated by editors or panograph.
    if let Some(name) = rel.file_name().and_then(|s| s.to_str()) {
        if name.ends_with(".tmp") || name.ends_with(".swp") || name.ends_with('~') {
            return false;
        }
    }

    true
}

fn expand_tilde_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        let home = std::env::var("HOME").ok()?;
        return Some(PathBuf::from(home).join(rest));
    }
    Some(PathBuf::from(trimmed))
}

fn write_pid_and_status(runtime_dir: &Path, status: &DaemonStatus) -> McpResult<()> {
    fs::create_dir_all(runtime_dir)?;
    atomic_write(
        &runtime_dir.join("daemon.pid"),
        format!("{}\n", status.pid).as_bytes(),
    )?;
    let status_json = serde_json::to_vec_pretty(status)?;
    atomic_write(&runtime_dir.join("status.json"), &status_json)?;
    Ok(())
}

fn cleanup_runtime_files(runtime_dir: &Path, socket_path: Option<&Path>) {
    let _ = fs::remove_file(runtime_dir.join("daemon.pid"));
    let _ = fs::remove_file(runtime_dir.join("status.json"));
    if let Some(sp) = socket_path {
        let _ = fs::remove_file(sp);
    }
}

fn atomic_write(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let fname = dest.file_name().and_then(|s| s.to_str()).unwrap_or("meta");
    let tmp = dest.with_file_name(format!(".{fname}.tmp.{}", std::process::id()));
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, dest)?;
    Ok(())
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn handle_unix_client(
    stream: tokio::net::UnixStream,
    mcp: Arc<McpServerState>,
    repos: Arc<Mutex<HashMap<PathBuf, DaemonRepoStatus>>>,
    mode: DaemonMode,
    started_unix_secs: u64,
    max_repos: usize,
    idle_ttl_secs: u64,
    socket_path: Option<PathBuf>,
    mcp_sse_addr: Option<SocketAddr>,
    shutdown_tx: watch::Sender<bool>,
    watch_tx: mpsc::UnboundedSender<PathBuf>,
    activity_tx: mpsc::UnboundedSender<()>,
) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();
    // One id per connection: `@seen` must never hide a body that another client received.
    static NEXT_CONNECTION: AtomicU64 = AtomicU64::new(1);
    let session_id = format!(
        "unix-{}-{}",
        std::process::id(),
        NEXT_CONNECTION.fetch_add(1, Ordering::Relaxed)
    );

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let _ = activity_tx.send(());

        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            let _ = writer
                .write_all(b"{\"error\":\"invalid JSON\"}\n")
                .await;
            let _ = writer.flush().await;
            continue;
        };

        // Daemon control protocol (`{"pano_daemon": "status" | "watch" | "stop"}`).
        if let Some(cmd) = val.get("pano_daemon").and_then(Value::as_str) {
            let reply = match cmd {
                "status" => {
                    let mut list: Vec<DaemonRepoStatus> = repos
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .values()
                        .cloned()
                        .collect();
                    list.sort_by(|a, b| a.repo_root.cmp(&b.repo_root));
                    serde_json::to_value(DaemonStatus {
                        pid: std::process::id(),
                        mode,
                        started_unix_secs,
                        max_repos,
                        idle_ttl_secs,
                        socket_path: socket_path.as_ref().map(|p| p.display().to_string()),
                        mcp_sse_addr: mcp_sse_addr.map(|a| a.to_string()),
                        repos: list,
                    })
                    .unwrap_or_else(|_| json!({ "error": "serialize status" }))
                }
                "watch" => {
                    if let Some(p) = val.get("path").and_then(Value::as_str) {
                        match validate_project_path_safety(p) {
                            Ok(()) => {
                                let _ = watch_tx.send(PathBuf::from(p));
                                json!({ "ok": true, "watching": p })
                            }
                            Err(err) => json!({ "ok": false, "error": err.to_string() }),
                        }
                    } else {
                        json!({ "ok": false, "error": "missing path" })
                    }
                }
                "stop" => {
                    let _ = shutdown_tx.send(true);
                    json!({ "ok": true, "stopping": true })
                }
                other => json!({ "ok": false, "error": format!("unknown command '{other}'") }),
            };
            let mut out = serde_json::to_string(&reply).unwrap_or_else(|_| "{}".to_string());
            out.push('\n');
            let _ = writer.write_all(out.as_bytes()).await;
            let _ = writer.flush().await;
            if cmd == "stop" {
                break;
            }
            continue;
        }

        // Standard JSON-RPC 2.0 multiplexed onto the shared `McpServerState`!
        if let Some(resp) = mcp.handle_jsonrpc_async(val, session_id.clone()).await {
            let mut out = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string());
            out.push('\n');
            if writer.write_all(out.as_bytes()).await.is_err() {
                break;
            }
            let _ = writer.flush().await;
        }
    }
}
