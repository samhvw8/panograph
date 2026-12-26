//! Unified single-port HTTP/SSE server (`axum` on `tokio` `current_thread`) serving BOTH:
//! - MCP Streamable HTTP+SSE (`POST`/`GET`/`DELETE /mcp`) & legacy MCP HTTP+SSE (`GET /sse` + `POST /message?sessionId=<id>`)
//! - `/v1/*` Remote CLI & CI Snapshot API (`POST /v1/query`, `GET`/`PUT /v1/snapshots/{repo}/{commit}`, `GET /v1/events`)
//! - `GET /healthz` probe
//!
//! Strictly zero gRPC dependencies. Enforces loopback-only default bind, non-loopback
//! refusal without BOTH `--allow-remote` AND `--token`, constant-time Bearer auth,
//! strict `Origin` + `Host` allowlists (`403 Forbidden`), `25s` `: ping` heartbeats,
//! `Last-Event-ID` replay buffers, atomic `--port-file`, and clean graceful drain.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use pano_storage::portable::{PortableUnpackOptions, unpack_portable_snapshot};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, watch};
use tokio_stream::Stream;
use tokio_stream::wrappers::UnboundedReceiverStream;

use crate::protocol::{McpServerState, V1QueryResponse};
use crate::{DEFAULT_SSE_LISTEN, MCP_SCHEMA_VERSION, McpError, McpResult};

/// Default SSE heartbeat comment interval (`25s`).
pub const DEFAULT_HEARTBEAT_SECS: u64 = 25;

/// Default bounded per-session / `/v1/events` replay ring buffer size for `Last-Event-ID`.
pub const DEFAULT_EVENT_BUFFER_SIZE: usize = 128;

/// Maximum `.tar.zst` upload size for `PUT /v1/snapshots/{repo}/{commit}` (`64 MiB`).
const MAX_SNAPSHOT_UPLOAD_BYTES: usize = 64 * 1024 * 1024;

/// Configuration for the unified HTTP/SSE MCP + `/v1/*` server.
#[derive(Debug, Clone)]
pub struct HttpServerConfig {
    /// Socket address to bind (`127.0.0.1:7521` default, `127.0.0.1:0` ephemeral).
    pub listen_addr: String,
    /// Must be `true` together with `token` to permit binding a non-loopback address.
    pub allow_remote: bool,
    /// Optional on loopback; mandatory whenever `allow_remote == true`.
    pub token: Option<String>,
    /// Optional path where the bound TCP port is written atomically and removed on drop.
    pub port_file: Option<PathBuf>,
    /// Directory storing uploaded portable `.tar.zst` snapshots (`objects/` and `repos/`).
    pub snapshot_store_dir: Option<PathBuf>,
    /// SSE `: ping` keepalive interval (default `25s`).
    pub heartbeat_interval: Duration,
    /// Bounded replay ring-buffer capacity for `Last-Event-ID` resume.
    pub event_buffer_size: usize,
    /// Graceful drain window on shutdown (default `5s`).
    pub shutdown_grace: Duration,
}

impl Default for HttpServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: DEFAULT_SSE_LISTEN.to_string(),
            allow_remote: false,
            token: None,
            port_file: None,
            snapshot_store_dir: None,
            heartbeat_interval: Duration::from_secs(DEFAULT_HEARTBEAT_SECS),
            event_buffer_size: DEFAULT_EVENT_BUFFER_SIZE,
            shutdown_grace: Duration::from_secs(5),
        }
    }
}

/// Notification event published on `GET /v1/events` when a snapshot is stored or updated.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexReadyEvent {
    pub event: String,
    pub repo: String,
    pub commit: String,
    pub epoch: u64,
    pub content_hash: String,
    pub bytes: u64,
}

/// Request payload for `POST /v1/query`.
#[derive(Debug, Clone, Deserialize)]
pub struct V1QueryRequest {
    #[serde(default = "default_v1_tool")]
    pub tool: String,
    #[serde(default = "default_v1_format")]
    pub format: String,
    #[serde(default)]
    pub args: Map<String, Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

fn default_v1_tool() -> String {
    "query".to_string()
}

fn default_v1_format() -> String {
    "json".to_string()
}

#[derive(Debug, Clone)]
struct SseRecord {
    id: u64,
    event_name: String,
    data: String,
}

struct StreamSession {
    ring: VecDeque<SseRecord>,
    tx: broadcast::Sender<SseRecord>,
}

struct LegacySession {
    ring: VecDeque<SseRecord>,
    tx: mpsc::UnboundedSender<SseRecord>,
}

/// Shared runtime state for the HTTP/SSE server.
pub struct HttpAppState {
    mcp: Arc<McpServerState>,
    allow_remote: bool,
    token: Option<String>,
    snapshot_store_dir: PathBuf,
    heartbeat_interval: Duration,
    event_buffer_size: usize,
    started_at: Instant,
    next_event_id: AtomicU64,
    next_session_seq: AtomicU64,
    stream_sessions: Mutex<HashMap<String, StreamSession>>,
    legacy_sessions: Mutex<HashMap<String, LegacySession>>,
    v1_events_ring: Mutex<VecDeque<SseRecord>>,
    v1_events_tx: broadcast::Sender<SseRecord>,
    shutdown_rx: watch::Receiver<bool>,
}

impl HttpAppState {
    fn next_session_id(&self, prefix: &str) -> String {
        let seq = self.next_session_seq.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = self.started_at.elapsed().as_nanos();
        let digest = blake3::hash(format!("{prefix}:{pid}:{seq}:{nanos}").as_bytes());
        format!("{prefix}-{}", &digest.to_hex()[..16])
    }

    fn next_event_id(&self) -> u64 {
        self.next_event_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Publish an `index_ready` notification to all `/v1/events` subscribers and replay buffer.
    pub fn publish_index_ready(&self, ev: &IndexReadyEvent) {
        let id = self.next_event_id();
        let data = serde_json::to_string(ev).unwrap_or_else(|_| "{}".to_string());
        let record = SseRecord {
            id,
            event_name: "index_ready".to_string(),
            data,
        };
        {
            let mut ring = self.v1_events_ring.lock().unwrap_or_else(|e| e.into_inner());
            if ring.len() >= self.event_buffer_size {
                ring.pop_front();
            }
            ring.push_back(record.clone());
        }
        let _ = self.v1_events_tx.send(record);
    }

    fn ensure_stream_session(&self, session_id: &str) -> broadcast::Receiver<SseRecord> {
        let mut sessions = self
            .stream_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = sessions
            .entry(session_id.to_string())
            .or_insert_with(|| {
                let (tx, _) = broadcast::channel(self.event_buffer_size.max(16));
                StreamSession {
                    ring: VecDeque::with_capacity(self.event_buffer_size),
                    tx,
                }
            });
        entry.tx.subscribe()
    }

    fn push_stream_event(&self, session_id: &str, event_name: &str, data: String) -> SseRecord {
        let id = self.next_event_id();
        let record = SseRecord {
            id,
            event_name: event_name.to_string(),
            data,
        };
        let mut sessions = self
            .stream_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = sessions
            .entry(session_id.to_string())
            .or_insert_with(|| {
                let (tx, _) = broadcast::channel(self.event_buffer_size.max(16));
                StreamSession {
                    ring: VecDeque::with_capacity(self.event_buffer_size),
                    tx,
                }
            });
        if entry.ring.len() >= self.event_buffer_size {
            entry.ring.pop_front();
        }
        entry.ring.push_back(record.clone());
        let _ = entry.tx.send(record.clone());
        record
    }
}

/// RAII guard that removes `--port-file` automatically on shutdown or drop.
struct PortFileGuard {
    path: Option<PathBuf>,
}

impl PortFileGuard {
    fn create(path: Option<PathBuf>, port: u16) -> McpResult<Self> {
        if let Some(ref p) = path {
            write_port_file_atomic(p, port)?;
        }
        Ok(Self { path })
    }

    fn remove_now(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

impl Drop for PortFileGuard {
    fn drop(&mut self) {
        self.remove_now();
    }
}

/// Running HTTP/SSE server handle returned by [`bind_http_server`].
pub struct HttpServerHandle {
    local_addr: SocketAddr,
    app_state: Arc<HttpAppState>,
    shutdown_tx: watch::Sender<bool>,
    join_handle: tokio::task::JoinHandle<()>,
    port_file_guard: PortFileGuard,
}

impl HttpServerHandle {
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[must_use]
    pub fn app_state(&self) -> &Arc<HttpAppState> {
        &self.app_state
    }

    /// Gracefully drain active SSE streams and HTTP requests, and remove `--port-file`.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
        self.port_file_guard.remove_now();
    }
}

/// Parse `listen_addr` and enforce the mandatory security-by-default loopback invariant:
/// refuses any non-loopback address unless BOTH `allow_remote == true` AND `token` is non-empty.
pub fn parse_and_validate_bind_addr(
    listen_addr: &str,
    allow_remote: bool,
    token: Option<&str>,
) -> McpResult<SocketAddr> {
    let trimmed = listen_addr.trim();
    let addr: SocketAddr = if let Some(port_str) = trimmed.strip_prefix("localhost:") {
        let port: u16 = port_str.parse().map_err(|_| McpError::InvalidBindAddr {
            addr: listen_addr.to_string(),
            reason: "invalid port after localhost:".to_string(),
        })?;
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    } else {
        trimmed.parse().map_err(|err| McpError::InvalidBindAddr {
            addr: listen_addr.to_string(),
            reason: format!("{err}"),
        })?
    };

    if !addr.ip().is_loopback() {
        let has_token = token.is_some_and(|t| !t.trim().is_empty());
        if !(allow_remote && has_token) {
            return Err(McpError::NonLoopbackRefused {
                addr: listen_addr.to_string(),
            });
        }
    }

    Ok(addr)
}

/// Constant-time comparison of two secret tokens using `blake3` digest XOR accumulation.
///
/// Hashing both inputs to fixed 32-byte digests avoids leaking token length as well as bytes.
#[must_use]
pub fn constant_time_token_eq(expected: &str, provided: &str) -> bool {
    let a = blake3::hash(expected.as_bytes());
    let b = blake3::hash(provided.as_bytes());
    let mut diff = 0u8;
    for (x, y) in a.as_bytes().iter().zip(b.as_bytes().iter()) {
        diff |= x ^ y;
    }
    diff == 0 && expected.len() == provided.len()
}

/// Strict loopback `Origin` header check (CSRF & DNS-rebinding defense).
///
/// Native CLI/MCP/CI clients send no `Origin` header (`None` -> allowed).
/// Any browser `Origin` must be strictly `http(s)://127.0.0.1[:port]`,
/// `http(s)://localhost[:port]`, or `http(s)://[::1][:port]`.
#[must_use]
pub fn is_allowed_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else {
        return false;
    };

    // Reject path, query, fragment, whitespace, or userinfo (`@`).
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
        || rest.chars().any(char::is_whitespace)
    {
        return false;
    }

    is_loopback_host_port(rest)
}

/// Strict `Host` header validation (DNS-rebinding defense).
///
/// When `allow_remote` is `false`, only `127.0.0.1[:port]`, `localhost[:port]`,
/// and `[::1][:port]` are accepted.
#[must_use]
pub fn is_allowed_host(host: &str, allow_remote: bool) -> bool {
    if allow_remote {
        return true;
    }
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('@') {
        return false;
    }
    is_loopback_host_port(trimmed)
}

fn is_loopback_host_port(authority: &str) -> bool {
    if let Some(after_bracket) = authority.strip_prefix("[::1]") {
        return after_bracket.is_empty()
            || after_bracket
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.parse::<u16>().is_ok());
    }
    let (host, port_opt) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(p) = port_opt {
        if p.is_empty() || p.parse::<u16>().is_err() {
            return false;
        }
    }
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost")
}

/// Bind the unified HTTP/SSE server, atomically write `--port-file`, and spawn serving loop.
pub async fn bind_http_server(
    mcp: Arc<McpServerState>,
    config: HttpServerConfig,
) -> McpResult<HttpServerHandle> {
    let bind_addr = parse_and_validate_bind_addr(
        &config.listen_addr,
        config.allow_remote,
        config.token.as_deref(),
    )?;

    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;

    let port_file_guard = PortFileGuard::create(config.port_file.clone(), local_addr.port())?;

    let snapshot_store_dir = config
        .snapshot_store_dir
        .clone()
        .unwrap_or_else(default_snapshot_store_dir);
    let _ = fs::create_dir_all(&snapshot_store_dir);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (v1_events_tx, _) = broadcast::channel(config.event_buffer_size.max(16));

    let app_state = Arc::new(HttpAppState {
        mcp,
        allow_remote: config.allow_remote,
        token: config.token.clone(),
        snapshot_store_dir,
        heartbeat_interval: config.heartbeat_interval,
        event_buffer_size: config.event_buffer_size.max(16),
        started_at: Instant::now(),
        next_event_id: AtomicU64::new(1),
        next_session_seq: AtomicU64::new(1),
        stream_sessions: Mutex::new(HashMap::new()),
        legacy_sessions: Mutex::new(HashMap::new()),
        v1_events_ring: Mutex::new(VecDeque::with_capacity(config.event_buffer_size.max(16))),
        v1_events_tx,
        shutdown_rx: shutdown_rx.clone(),
    });

    let router = build_router(Arc::clone(&app_state));
    let mut serve_shutdown = shutdown_rx.clone();
    let mut tel_shutdown = shutdown_rx;
    let tel_mcp = Arc::clone(&app_state.mcp);
    let grace = config.shutdown_grace;

    tokio::spawn(async move {
        let secs = tel_mcp.telemetry().config().flush_interval_secs.max(1);
        let mut tick = tokio::time::interval(Duration::from_secs(secs));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    tel_mcp.telemetry().flush_if_due();
                }
                _ = tel_shutdown.wait_for(|&v| v) => {
                    tel_mcp.flush_telemetry();
                    break;
                }
            }
        }
    });

    let join_handle = tokio::spawn(async move {
        let server = axum::serve(listener, router).with_graceful_shutdown(async move {
            let _ = serve_shutdown.wait_for(|&v| v).await;
        });
        let _ = tokio::time::timeout(grace + Duration::from_secs(3600 * 24 * 365), server).await;
    });

    Ok(HttpServerHandle {
        local_addr,
        app_state,
        shutdown_tx,
        join_handle,
        port_file_guard,
    })
}

/// Bind and serve the HTTP/SSE server until `SIGINT` / `SIGTERM`, draining cleanly before exit.
pub async fn serve_http(mcp: Arc<McpServerState>, config: HttpServerConfig) -> McpResult<()> {
    let handle = bind_http_server(mcp, config).await?;
    wait_for_shutdown_signal().await;
    handle.shutdown().await;
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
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
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn build_router(state: Arc<HttpAppState>) -> Router {
    let snapshot_routes = Router::new()
        .route(
            "/v1/snapshots/{repo}/{commit}",
            get(handle_get_snapshot).put(handle_put_snapshot),
        )
        .layer(DefaultBodyLimit::max(MAX_SNAPSHOT_UPLOAD_BYTES));

    let authed_routes = Router::new()
        .route(
            "/mcp",
            post(handle_post_mcp)
                .get(handle_get_mcp)
                .delete(handle_delete_mcp),
        )
        .route("/sse", get(handle_legacy_sse))
        .route("/message", post(handle_legacy_message))
        .route("/v1/query", post(handle_v1_query))
        .route("/v1/events", get(handle_v1_events))
        .merge(snapshot_routes)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            bearer_auth_middleware,
        ));

    Router::new()
        .route("/healthz", get(handle_healthz))
        .merge(authed_routes)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            origin_and_host_middleware,
        ))
        .with_state(state)
}

// =============================================================================
// Security Middleware
// =============================================================================

async fn origin_and_host_middleware(
    State(state): State<Arc<HttpAppState>>,
    req: Request,
    next: Next,
) -> Response {
    let headers = req.headers();

    if let Some(origin_val) = headers.get(header::ORIGIN) {
        let Ok(origin_str) = origin_val.to_str() else {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "invalid Origin header" })),
            )
                .into_response();
        };
        if !is_allowed_origin(origin_str) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "forbidden Origin header",
                    "origin": origin_str
                })),
            )
                .into_response();
        }
    }

    if let Some(host_val) = headers.get(header::HOST) {
        let Ok(host_str) = host_val.to_str() else {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "invalid Host header" })),
            )
                .into_response();
        };
        if !is_allowed_host(host_str, state.allow_remote) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "forbidden Host header (DNS-rebinding protection)",
                    "host": host_str
                })),
            )
                .into_response();
        }
    }

    next.run(req).await
}

async fn bearer_auth_middleware(
    State(state): State<Arc<HttpAppState>>,
    req: Request,
    next: Next,
) -> Response {
    let Some(ref expected) = state.token else {
        return next.run(req).await;
    };

    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")));

    match provided {
        Some(tok) if constant_time_token_eq(expected, tok) => next.run(req).await,
        _ => (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"panograph\"")],
            Json(json!({ "error": "unauthorized: valid Bearer token required" })),
        )
            .into_response(),
    }
}

// =============================================================================
// Health Probe
// =============================================================================

async fn handle_healthz(State(state): State<Arc<HttpAppState>>) -> impl IntoResponse {
    let repos = state.mcp.active_repos();
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "schema_version": MCP_SCHEMA_VERSION,
        "mode": "sse",
        "allow_remote": state.allow_remote,
        "active_repo_count": repos.len(),
        "active_repos": repos,
        "uptime_secs": state.started_at.elapsed().as_secs()
    }))
}

// =============================================================================
// Streamable HTTP + SSE MCP (`/mcp`)
// =============================================================================

const HEADER_MCP_SESSION_ID: &str = "mcp-session-id";
const HEADER_LAST_EVENT_ID: &str = "last-event-id";
const HEADER_MCP_PROTOCOL_VERSION: &str = "mcp-protocol-version";
const SUPPORTED_MCP_PROTOCOL_VERSIONS: &[&str] = &[
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
    "2025-11-25",
];

fn validate_mcp_protocol_version(headers: &HeaderMap) -> Option<Response> {
    let raw = headers.get(HEADER_MCP_PROTOCOL_VERSION)?;
    let ver = raw.to_str().ok().map(str::trim).unwrap_or("");
    if ver.is_empty() || SUPPORTED_MCP_PROTOCOL_VERSIONS.contains(&ver) {
        return None;
    }
    Some(
        (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {
                    "code": -32600,
                    "message": format!(
                        "Unsupported MCP-Protocol-Version '{ver}'. Supported versions: {}",
                        SUPPORTED_MCP_PROTOCOL_VERSIONS.join(", ")
                    )
                }
            })),
        )
            .into_response(),
    )
}

async fn handle_post_mcp(
    State(state): State<Arc<HttpAppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(err_resp) = validate_mcp_protocol_version(&headers) {
        return err_resp;
    }
    let incoming_sid = headers
        .get(HEADER_MCP_SESSION_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let session_id = match incoming_sid {
        Some(sid) => {
            let exists = {
                let sessions = state
                    .stream_sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                sessions.contains_key(&sid)
            };
            if !exists {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": {
                            "code": -32001,
                            "message": format!("Session '{sid}' not found or terminated")
                        }
                    })),
                )
                    .into_response();
            }
            sid
        }
        None => {
            let sid = state.next_session_id("mcp");
            let _ = state.ensure_stream_session(&sid);
            sid
        }
    };

    let val: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {err}") }
                })),
            )
                .into_response();
        }
    };

    let wants_sse = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("text/event-stream") && !a.contains("application/json"));

    let response = state
        .mcp
        .handle_jsonrpc_async(val, session_id.clone())
        .await;

    let sid_header_name = HeaderName::from_static(HEADER_MCP_SESSION_ID);
    let sid_header_val =
        HeaderValue::from_str(&session_id).unwrap_or_else(|_| HeaderValue::from_static("mcp"));

    let Some(rpc_resp) = response else {
        let mut res = StatusCode::ACCEPTED.into_response();
        res.headers_mut().insert(sid_header_name, sid_header_val);
        return res;
    };

    let serialized = serde_json::to_string(&rpc_resp).unwrap_or_else(|_| "{}".to_string());
    let record = state.push_stream_event(&session_id, "message", serialized.clone());

    if wants_sse {
        let payload = format!(
            "id: {}\nevent: message\ndata: {}\n\n",
            record.id, record.data
        );
        let mut res = (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")],
            payload,
        )
            .into_response();
        res.headers_mut().insert(sid_header_name, sid_header_val);
        return res;
    }

    let mut res = (StatusCode::OK, Json(rpc_resp)).into_response();
    res.headers_mut().insert(sid_header_name, sid_header_val);
    res
}

async fn handle_get_mcp(
    State(state): State<Arc<HttpAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Some(err_resp) = validate_mcp_protocol_version(&headers) {
        return err_resp;
    }
    let incoming_sid = headers
        .get(HEADER_MCP_SESSION_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let session_id = match incoming_sid {
        Some(sid) => {
            let exists = {
                let sessions = state
                    .stream_sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                sessions.contains_key(&sid)
            };
            if !exists {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": {
                            "code": -32001,
                            "message": format!("Session '{sid}' not found or terminated")
                        }
                    })),
                )
                    .into_response();
            }
            sid
        }
        None => state.next_session_id("mcp"),
    };

    let last_event_id = parse_last_event_id(&headers);
    let mut rx = state.ensure_stream_session(&session_id);

    let replay: Vec<SseRecord> = {
        let sessions = state
            .stream_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        sessions
            .get(&session_id)
            .map(|s| {
                s.ring
                    .iter()
                    .filter(|rec| last_event_id.is_some_and(|last| rec.id > last))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    };

    let (tx, out_rx) = mpsc::unbounded_channel::<Result<Event, Infallible>>();
    let mut shutdown_rx = state.shutdown_rx.clone();

    tokio::spawn(async move {
        for rec in replay {
            let ev = Event::default()
                .id(rec.id.to_string())
                .event(rec.event_name)
                .data(rec.data);
            if tx.send(Ok(ev)).is_err() {
                return;
            }
        }
        loop {
            tokio::select! {
                _ = shutdown_rx.wait_for(|&v| v) => {
                    break;
                }
                msg = rx.recv() => {
                    match msg {
                        Ok(rec) => {
                            let ev = Event::default()
                                .id(rec.id.to_string())
                                .event(rec.event_name)
                                .data(rec.data);
                            if tx.send(Ok(ev)).is_err() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    Sse::new(UnboundedReceiverStream::new(out_rx))
        .keep_alive(
            KeepAlive::new()
                .interval(state.heartbeat_interval)
                .text("ping"),
        )
        .into_response()
}

async fn handle_delete_mcp(
    State(state): State<Arc<HttpAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Some(err_resp) = validate_mcp_protocol_version(&headers) {
        return err_resp;
    }
    let session_id = headers
        .get(HEADER_MCP_SESSION_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");

    let existed = if !session_id.is_empty() {
        let mut sessions = state
            .stream_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        sessions.remove(session_id).is_some()
    } else {
        false
    };

    let status = if existed {
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    };

    (
        status,
        Json(json!({
            "closed": existed,
            "existed": existed,
            "session_id": session_id
        })),
    )
        .into_response()
}

// =============================================================================
// Legacy MCP HTTP+SSE (`/sse` + `/message?sessionId=<id>`)
// =============================================================================

#[derive(Debug, Deserialize)]
struct LegacyMessageQuery {
    #[serde(rename = "sessionId")]
    session_id: String,
}

async fn handle_legacy_sse(
    State(state): State<Arc<HttpAppState>>,
    headers: HeaderMap,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let session_id = state.next_session_id("sse");
    let (msg_tx, mut msg_rx) = mpsc::unbounded_channel::<SseRecord>();
    let _ = parse_last_event_id(&headers);

    {
        let mut sessions = state
            .legacy_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        sessions.insert(
            session_id.clone(),
            LegacySession {
                ring: VecDeque::with_capacity(state.event_buffer_size),
                tx: msg_tx,
            },
        );
    }

    let (out_tx, out_rx) = mpsc::unbounded_channel::<Result<Event, Infallible>>();
    let mut shutdown_rx = state.shutdown_rx.clone();
    let state_cleanup = Arc::clone(&state);
    let sid_for_task = session_id.clone();

    tokio::spawn(async move {
        // Emit mandatory initial endpoint event.
        let endpoint_ev = Event::default()
            .event("endpoint")
            .data(format!("/message?sessionId={sid_for_task}"));
        if out_tx.send(Ok(endpoint_ev)).is_err() {
            let mut sessions = state_cleanup
                .legacy_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            sessions.remove(&sid_for_task);
            return;
        }

        loop {
            tokio::select! {
                _ = shutdown_rx.wait_for(|&v| v) => {
                    break;
                }
                maybe_rec = msg_rx.recv() => {
                    let Some(rec) = maybe_rec else {
                        break;
                    };
                    let ev = Event::default()
                        .id(rec.id.to_string())
                        .event(rec.event_name)
                        .data(rec.data);
                    if out_tx.send(Ok(ev)).is_err() {
                        break;
                    }
                }
            }
        }

        let mut sessions = state_cleanup
            .legacy_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        sessions.remove(&sid_for_task);
    });

    Sse::new(UnboundedReceiverStream::new(out_rx)).keep_alive(
        KeepAlive::new()
            .interval(state.heartbeat_interval)
            .text("ping"),
    )
}

async fn handle_legacy_message(
    State(state): State<Arc<HttpAppState>>,
    Query(query): Query<LegacyMessageQuery>,
    body: Bytes,
) -> Response {
    let session_exists = {
        let sessions = state
            .legacy_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        sessions.contains_key(&query.session_id)
    };
    if !session_exists {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("unknown SSE sessionId '{}'", query.session_id) })),
        )
            .into_response();
    }

    let val: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Parse error: {err}") })),
            )
                .into_response();
        }
    };

    let response = state
        .mcp
        .handle_jsonrpc_async(val, query.session_id.clone())
        .await;

    if let Some(rpc_resp) = response {
        let data = serde_json::to_string(&rpc_resp).unwrap_or_else(|_| "{}".to_string());
        let id = state.next_event_id();
        let rec = SseRecord {
            id,
            event_name: "message".to_string(),
            data,
        };
        let mut sessions = state
            .legacy_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(sess) = sessions.get_mut(&query.session_id) {
            if sess.ring.len() >= state.event_buffer_size {
                sess.ring.pop_front();
            }
            sess.ring.push_back(rec.clone());
            let _ = sess.tx.send(rec);
        }
    }

    (StatusCode::ACCEPTED, Json(json!({ "accepted": true }))).into_response()
}

// =============================================================================
// `/v1/*` Remote CLI & CI Snapshot API
// =============================================================================

async fn handle_v1_query(
    State(state): State<Arc<HttpAppState>>,
    Json(req): Json<V1QueryRequest>,
) -> Response {
    let mut merged = req.args;
    for (k, v) in req.extra {
        merged.entry(k).or_insert(v);
    }

    let tool = req.tool;
    let format = req.format;
    let mcp = Arc::clone(&state.mcp);
    let args_val = Value::Object(merged);

    let outcome = tokio::task::spawn_blocking(move || {
        mcp.execute_v1_query(&tool, &format, args_val, crate::protocol::REMOTE_SESSION_ID)
    })
    .await;

    match outcome {
        Ok(Ok(V1QueryResponse::Json(env))) => (StatusCode::OK, Json(env)).into_response(),
        Ok(Ok(V1QueryResponse::Text(text))) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            text,
        )
            .into_response(),
        Ok(Err(McpError::PathRefusal { path, reason })) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("E302: refused path '{path}': {reason}") })),
        )
            .into_response(),
        Ok(Err(McpError::PathValidation(err))) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
        Ok(Err(err)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("internal task failure: {join_err}") })),
        )
            .into_response(),
    }
}

async fn handle_put_snapshot(
    State(state): State<Arc<HttpAppState>>,
    AxumPath((repo, commit)): AxumPath<(String, String)>,
    body: Bytes,
) -> Response {
    if let Err(msg) = validate_snapshot_segment("repo", &repo)
        .and_then(|()| validate_snapshot_segment("commit", &commit))
    {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
    }

    if body.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "empty snapshot payload" })),
        )
            .into_response();
    }

    let store_dir = state.snapshot_store_dir.clone();
    let repo_clone = repo.clone();
    let commit_clone = commit.clone();
    let payload = body.to_vec();

    let stored = tokio::task::spawn_blocking(move || {
        validate_and_store_snapshot(&store_dir, &repo_clone, &commit_clone, &payload)
    })
    .await;

    match stored {
        Ok(Ok(meta)) => {
            let ev = IndexReadyEvent {
                event: "index_ready".to_string(),
                repo: repo.clone(),
                commit: commit.clone(),
                epoch: meta.epoch,
                content_hash: meta.content_hash.clone(),
                bytes: meta.bytes,
            };
            state.publish_index_ready(&ev);
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "repo": repo,
                    "commit": commit,
                    "epoch": meta.epoch,
                    "content_hash": meta.content_hash,
                    "bytes": meta.bytes,
                    "ref_updated": "refs/heads/main"
                })),
            )
                .into_response()
        }
        Ok(Err(err)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("internal task failure: {join_err}") })),
        )
            .into_response(),
    }
}

async fn handle_get_snapshot(
    State(state): State<Arc<HttpAppState>>,
    AxumPath((repo, commit)): AxumPath<(String, String)>,
) -> Response {
    if let Err(msg) = validate_snapshot_segment("repo", &repo)
        .and_then(|()| validate_snapshot_segment("commit", &commit))
    {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
    }

    let store_dir = state.snapshot_store_dir.clone();
    let res = tokio::task::spawn_blocking(move || load_stored_snapshot(&store_dir, &repo, &commit))
        .await;

    match res {
        Ok(Ok(Some((content_hash, bytes)))) => {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/zstd"),
            );
            if let Ok(hv) = HeaderValue::from_str(&content_hash) {
                headers.insert(HeaderName::from_static("x-pano-content-hash"), hv);
            }
            (StatusCode::OK, headers, bytes).into_response()
        }
        Ok(Ok(None)) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "snapshot not found" })),
        )
            .into_response(),
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("internal task failure: {join_err}") })),
        )
            .into_response(),
    }
}

async fn handle_v1_events(
    State(state): State<Arc<HttpAppState>>,
    headers: HeaderMap,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let last_event_id = parse_last_event_id(&headers);
    let mut rx = state.v1_events_tx.subscribe();

    let replay: Vec<SseRecord> = {
        let ring = state.v1_events_ring.lock().unwrap_or_else(|e| e.into_inner());
        ring.iter()
            .filter(|rec| last_event_id.is_some_and(|last| rec.id > last))
            .cloned()
            .collect()
    };

    let (tx, out_rx) = mpsc::unbounded_channel::<Result<Event, Infallible>>();
    let mut shutdown_rx = state.shutdown_rx.clone();

    tokio::spawn(async move {
        for rec in replay {
            let ev = Event::default()
                .id(rec.id.to_string())
                .event(rec.event_name)
                .data(rec.data);
            if tx.send(Ok(ev)).is_err() {
                return;
            }
        }

        loop {
            tokio::select! {
                _ = shutdown_rx.wait_for(|&v| v) => {
                    break;
                }
                msg = rx.recv() => {
                    match msg {
                        Ok(rec) => {
                            let ev = Event::default()
                                .id(rec.id.to_string())
                                .event(rec.event_name)
                                .data(rec.data);
                            if tx.send(Ok(ev)).is_err() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    Sse::new(UnboundedReceiverStream::new(out_rx)).keep_alive(
        KeepAlive::new()
            .interval(state.heartbeat_interval)
            .text("ping"),
    )
}

// =============================================================================
// Snapshot Content-Addressed Store & Helpers
// =============================================================================

struct StoredSnapshotMeta {
    epoch: u64,
    content_hash: String,
    bytes: u64,
}

fn validate_snapshot_segment(field: &str, seg: &str) -> Result<(), String> {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains('\0')
        || seg.len() > 128
        || !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "E302: invalid snapshot {field} segment '{seg}' (allowed: [A-Za-z0-9._-]+)"
        ));
    }
    Ok(())
}

fn validate_and_store_snapshot(
    store_dir: &Path,
    repo: &str,
    commit: &str,
    payload: &[u8],
) -> McpResult<StoredSnapshotMeta> {
    let tmp_root = store_dir.join(".tmp");
    fs::create_dir_all(&tmp_root)?;

    let content_hash = blake3::hash(payload).to_hex().to_string();
    let nonce = blake3::hash(
        format!(
            "{}:{}:{}:{}",
            std::process::id(),
            repo,
            commit,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        )
        .as_bytes(),
    )
    .to_hex()
    .to_string();

    let staging_dir = tmp_root.join(format!("validate-{}", &nonce[..16]));
    let bundle_tmp = tmp_root.join(format!("upload-{}.tar.zst", &nonce[..16]));
    fs::write(&bundle_tmp, payload)?;

    // Validate xxh3_128, extractor_abi_ver, VersionEnvelope, and E302 POSIX paths.
    let unpack_res = unpack_portable_snapshot(
        &bundle_tmp,
        &staging_dir,
        &PortableUnpackOptions::default(),
    );

    // Always clean up validation staging directory.
    let _ = fs::remove_dir_all(&staging_dir);

    let meta = match unpack_res {
        Ok(m) => m,
        Err(err) => {
            let _ = fs::remove_file(&bundle_tmp);
            return Err(McpError::Storage(err));
        }
    };

    // Content-addressed immutable storage: `<store>/objects/<blake3>.tar.zst`.
    let objects_dir = store_dir.join("objects");
    fs::create_dir_all(&objects_dir)?;
    let object_path = objects_dir.join(format!("{content_hash}.tar.zst"));
    if object_path.exists() {
        let _ = fs::remove_file(&bundle_tmp);
    } else {
        fs::rename(&bundle_tmp, &object_path)?;
    }

    // Commit pointer: `<store>/repos/<repo>/commits/<commit>.ref`.
    let repo_dir = store_dir.join("repos").join(repo);
    let commits_dir = repo_dir.join("commits");
    let refs_heads_dir = repo_dir.join("refs").join("heads");
    fs::create_dir_all(&commits_dir)?;
    fs::create_dir_all(&refs_heads_dir)?;

    atomic_write_text(
        &commits_dir.join(format!("{commit}.ref")),
        &format!("{content_hash}\n"),
    )?;
    // Atomically advance `refs/heads/main`.
    atomic_write_text(&refs_heads_dir.join("main"), &format!("{commit}\n"))?;

    Ok(StoredSnapshotMeta {
        epoch: meta.manifest.epoch,
        content_hash,
        bytes: payload.len() as u64,
    })
}

fn load_stored_snapshot(
    store_dir: &Path,
    repo: &str,
    commit: &str,
) -> McpResult<Option<(String, Vec<u8>)>> {
    let repo_dir = store_dir.join("repos").join(repo);
    let resolved_commit = if commit == "main" || commit == "latest" {
        let ref_path = repo_dir.join("refs").join("heads").join("main");
        if !ref_path.is_file() {
            return Ok(None);
        }
        fs::read_to_string(&ref_path)?.trim().to_string()
    } else {
        commit.to_string()
    };

    let commit_ref = repo_dir
        .join("commits")
        .join(format!("{resolved_commit}.ref"));
    if !commit_ref.is_file() {
        return Ok(None);
    }
    let content_hash = fs::read_to_string(&commit_ref)?.trim().to_string();
    let object_path = store_dir
        .join("objects")
        .join(format!("{content_hash}.tar.zst"));
    if !object_path.is_file() {
        return Ok(None);
    }
    let bytes = fs::read(&object_path)?;
    Ok(Some((content_hash, bytes)))
}

fn atomic_write_text(dest: &Path, content: &str) -> std::io::Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let file_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let tmp = dest.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
    fs::write(&tmp, content.as_bytes())?;
    fs::rename(&tmp, dest)?;
    Ok(())
}

fn write_port_file_atomic(path: &Path, port: u16) -> McpResult<()> {
    atomic_write_text(path, &format!("{port}\n")).map_err(|err| McpError::PortFile {
        path: path.to_path_buf(),
        reason: err.to_string(),
    })
}

fn parse_last_event_id(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(HEADER_LAST_EVENT_ID)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn default_snapshot_store_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("panograph/snapshots");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join(".cache/panograph/snapshots");
        }
    }
    std::env::temp_dir().join("panograph-snapshots")
}
