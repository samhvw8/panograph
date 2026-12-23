//! Ephemeral `127.0.0.1:0` bidirectional browser sync server (`pano-viz::serve`).
//!
//! Strictly zero `tokio`, `hyper`, or `axum`: built directly on `std::net::TcpListener`
//! and `std::thread`.
//!
//! Security & protocol:
//! - Random 128-bit hex session token (`?token=<32hex>` or `Authorization: Bearer <32hex>`).
//! - Strict loopback `Host` header check (prevents DNS rebinding).
//! - Strict CSP header (`default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'`).
//! - `GET /` serves the live-sync interactive HTML.
//! - `GET /events` streams SSE events (`focus_node`, `select_pill`, `toggle_diff`, `basket_update`, `graph_reload`, `shutdown`).
//! - `POST /intent` delivers browser actions (`focus`, `stage_basket`, `open_editor`, `toggle_pkg`) into the TUI `mpsc::Receiver`.

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::VizError;
use crate::html::render_html_with_sync;
use crate::ir::{ThemeMode, VizGraph};

const MAX_INTENT_BODY_BYTES: usize = 64 * 1024;
const CSP_HEADER: &str = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'";

/// Event pushed from the TUI / CLI to connected browsers over `GET /events` (SSE).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum SyncEvent {
    FocusNode { id: String },
    SelectPill { id: String },
    ToggleDiff { diff_only: bool },
    BasketUpdate { count: usize, tokens_estimate: usize },
    GraphReload { schema_version: u16, visible_cards: usize },
    Shutdown,
}

impl SyncEvent {
    fn sse_event_name(&self) -> &'static str {
        match self {
            Self::FocusNode { .. } => "focus_node",
            Self::SelectPill { .. } => "select_pill",
            Self::ToggleDiff { .. } => "toggle_diff",
            Self::BasketUpdate { .. } => "basket_update",
            Self::GraphReload { .. } => "graph_reload",
            Self::Shutdown => "shutdown",
        }
    }

    fn to_sse_frame(&self) -> String {
        let name = self.sse_event_name();
        let payload = match self {
            Self::FocusNode { id } => serde_json::json!({ "id": id }).to_string(),
            Self::SelectPill { id } => serde_json::json!({ "id": id }).to_string(),
            Self::ToggleDiff { diff_only } => {
                serde_json::json!({ "diff_only": diff_only }).to_string()
            }
            Self::BasketUpdate {
                count,
                tokens_estimate,
            } => serde_json::json!({ "count": count, "tokens_estimate": tokens_estimate }).to_string(),
            Self::GraphReload {
                schema_version,
                visible_cards,
            } => serde_json::json!({ "schema_version": schema_version, "visible_cards": visible_cards })
                .to_string(),
            Self::Shutdown => String::from("{}"),
        };
        format!("event: {name}\ndata: {payload}\n\n")
    }
}

/// Action sent from the browser to the TUI over `POST /intent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentOp {
    Focus,
    StageBasket,
    OpenEditor,
    TogglePkg,
}

/// Deserialized payload received on `POST /intent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserIntent {
    pub op: IntentOp,
    pub id: String,
}

struct SharedState {
    token: String,
    port: u16,
    theme: Mutex<ThemeMode>,
    graph: Mutex<VizGraph>,
    sse_clients: Mutex<Vec<TcpStream>>,
    intent_tx: Mutex<mpsc::Sender<BrowserIntent>>,
    shutdown: AtomicBool,
}

/// Running ephemeral `127.0.0.1:0` browser sync server handle.
///
/// Dropping the handle automatically sends `shutdown` to SSE clients and terminates the listener.
pub struct BrowserSyncServer {
    addr: SocketAddr,
    state: Arc<SharedState>,
    intent_rx: mpsc::Receiver<BrowserIntent>,
    accept_thread: Option<JoinHandle<()>>,
}

impl BrowserSyncServer {
    /// Bind an ephemeral `127.0.0.1:0` TCP listener and start the background accept loop.
    pub fn start(graph: VizGraph, theme: ThemeMode) -> Result<Self, VizError> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let token = generate_token_128_hex();
        let (intent_tx, intent_rx) = mpsc::channel();

        let state = Arc::new(SharedState {
            token,
            port: addr.port(),
            theme: Mutex::new(theme),
            graph: Mutex::new(graph),
            sse_clients: Mutex::new(Vec::new()),
            intent_tx: Mutex::new(intent_tx),
            shutdown: AtomicBool::new(false),
        });

        let thread_state = Arc::clone(&state);
        let accept_thread = thread::Builder::new()
            .name("pano-viz-serve".to_string())
            .spawn(move || accept_loop(listener, thread_state))?;

        Ok(Self {
            addr,
            state,
            intent_rx,
            accept_thread: Some(accept_thread),
        })
    }

    /// Full loopback URL including the 128-bit session token.
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/?token={}", self.addr.port(), self.state.token)
    }

    /// Ephemeral TCP port assigned by the OS.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Bound loopback socket address.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// 32-character hex session token required on every request.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.state.token
    }

    /// Access the channel receiving [`BrowserIntent`] actions posted from the browser.
    #[must_use]
    pub fn intent_receiver(&self) -> &mpsc::Receiver<BrowserIntent> {
        &self.intent_rx
    }

    /// Non-blocking poll for the next [`BrowserIntent`].
    pub fn try_recv_intent(&self) -> Result<BrowserIntent, mpsc::TryRecvError> {
        self.intent_rx.try_recv()
    }

    /// Wait up to `timeout` for the next [`BrowserIntent`].
    pub fn recv_intent_timeout(
        &self,
        timeout: Duration,
    ) -> Result<BrowserIntent, mpsc::RecvTimeoutError> {
        self.intent_rx.recv_timeout(timeout)
    }

    /// Broadcast an SSE [`SyncEvent`] to all currently connected browser tabs.
    /// Returns the number of live clients that accepted the frame.
    pub fn push_event(&self, event: SyncEvent) -> usize {
        broadcast_sse(&self.state, &event)
    }

    /// Replace the served [`VizGraph`] and push a `graph_reload` SSE event.
    pub fn update_graph(&self, graph: VizGraph) {
        let schema_version = graph.schema_version;
        let visible_cards = graph.stats.visible_cards;
        if let Ok(mut guard) = self.state.graph.lock() {
            *guard = graph;
        }
        self.push_event(SyncEvent::GraphReload {
            schema_version,
            visible_cards,
        });
    }

    /// Gracefully shut down the server, notify connected browsers, and join the listener thread.
    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        if self.state.shutdown.swap(true, Ordering::SeqCst) {
            return;
        }
        // Notify and close all connected SSE streams.
        let _ = broadcast_sse(&self.state, &SyncEvent::Shutdown);
        if let Ok(mut clients) = self.state.sse_clients.lock() {
            for stream in clients.drain(..) {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
        // Wake blocking `listener.accept()` immediately with a dummy loopback connection.
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for BrowserSyncServer {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn accept_loop(listener: TcpListener, state: Arc<SharedState>) {
    loop {
        if state.shutdown.load(Ordering::SeqCst) {
            break;
        }
        match listener.accept() {
            Ok((stream, _peer)) => {
                if state.shutdown.load(Ordering::SeqCst) {
                    let _ = stream.shutdown(Shutdown::Both);
                    break;
                }
                let _ = stream.set_nonblocking(false);
                let conn_state = Arc::clone(&state);
                let _ = thread::Builder::new()
                    .name("pano-viz-conn".to_string())
                    .spawn(move || handle_connection(stream, conn_state));
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                if state.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn handle_connection(mut stream: TcpStream, state: Arc<SharedState>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);

    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        let _ = write_http_response(&mut stream, "400 Bad Request", "text/plain", "Bad request");
        return;
    }
    let method = parts[0];
    let target = parts[1];

    // Parse headers.
    let mut host_header: Option<String> = None;
    let mut auth_header: Option<String> = None;
    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap_or(0);
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            match key.as_str() {
                "host" => host_header = Some(val),
                "authorization" => auth_header = Some(val),
                "content-length" => {
                    content_length = val.parse::<usize>().unwrap_or(0);
                }
                _ => {}
            }
        }
    }

    // Security gate 1: Strict loopback Host validation (DNS-rebinding protection).
    if !is_valid_loopback_host(host_header.as_deref(), state.port) {
        let _ = write_http_response(
            &mut stream,
            "403 Forbidden",
            "text/plain",
            "Forbidden: non-loopback Host header",
        );
        return;
    }

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };

    // Security gate 2: 128-bit session token validation (?token=... or Authorization: Bearer ...).
    let provided_token = query
        .and_then(|q| extract_query_param(q, "token"))
        .or_else(|| {
            auth_header
                .as_deref()
                .and_then(|h| h.strip_prefix("Bearer ").map(str::trim).map(str::to_string))
        });
    let token_ok = provided_token
        .as_deref()
        .is_some_and(|t| constant_time_eq(t.as_bytes(), state.token.as_bytes()));
    if !token_ok {
        let _ = write_http_response(
            &mut stream,
            "403 Forbidden",
            "text/plain",
            "Forbidden: invalid or missing session token",
        );
        return;
    }

    match (method, path) {
        ("GET", "/") => {
            let html = {
                let graph = state.graph.lock().ok().map(|g| g.clone());
                let theme = state.theme.lock().ok().map(|t| *t).unwrap_or(ThemeMode::Light);
                match graph {
                    Some(g) => render_html_with_sync(&g, theme, Some(&state.token)),
                    None => String::from("<!doctype html><html><body>Unavailable</body></html>"),
                }
            };
            let _ = write_http_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                &html,
            );
        }
        ("GET", "/events") => {
            let header = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/event-stream\r\n\
                 Cache-Control: no-cache\r\n\
                 Connection: keep-alive\r\n\
                 X-Content-Type-Options: nosniff\r\n\
                 Content-Security-Policy: {CSP_HEADER}\r\n\
                 \r\n\
                 : connected\n\n"
            );
            let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
            // Hold `sse_clients` lock across handshake + registration so any caller that
            // observes `: connected` is guaranteed to be registered for subsequent broadcasts.
            if let Ok(mut clients) = state.sse_clients.lock() {
                if state.shutdown.load(Ordering::SeqCst) {
                    let _ = stream.shutdown(Shutdown::Both);
                } else if stream.write_all(header.as_bytes()).is_ok() && stream.flush().is_ok() {
                    clients.push(stream);
                }
            }
        }
        ("POST", "/intent") => {
            if content_length > MAX_INTENT_BODY_BYTES {
                let _ = write_http_response(
                    &mut stream,
                    "413 Payload Too Large",
                    "application/json",
                    "{\"ok\":false,\"error\":\"payload too large\"}",
                );
                return;
            }
            let mut body = vec![0u8; content_length];
            if content_length > 0 && reader.read_exact(&mut body).is_err() {
                let _ = write_http_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    "{\"ok\":false,\"error\":\"incomplete body\"}",
                );
                return;
            }
            match serde_json::from_slice::<BrowserIntent>(&body) {
                Ok(intent) => {
                    if let Ok(tx) = state.intent_tx.lock() {
                        let _ = tx.send(intent);
                    }
                    let _ = write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        "{\"ok\":true}",
                    );
                }
                Err(_) => {
                    let _ = write_http_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        "{\"ok\":false,\"error\":\"invalid intent json\"}",
                    );
                }
            }
        }
        _ => {
            let _ = write_http_response(&mut stream, "404 Not Found", "text/plain", "Not found");
        }
    }
}

fn broadcast_sse(state: &SharedState, event: &SyncEvent) -> usize {
    let frame = event.to_sse_frame();
    let bytes = frame.as_bytes();
    let Ok(mut clients) = state.sse_clients.lock() else {
        return 0;
    };
    let mut delivered = 0usize;
    clients.retain_mut(|stream| {
        if stream.write_all(bytes).is_ok() && stream.flush().is_ok() {
            delivered += 1;
            true
        } else {
            let _ = stream.shutdown(Shutdown::Both);
            false
        }
    });
    delivered
}

fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: {CSP_HEADER}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

fn is_valid_loopback_host(host: Option<&str>, port: u16) -> bool {
    let Some(raw) = host else {
        return false;
    };
    let h = raw.trim().to_ascii_lowercase();
    let p = port.to_string();
    h == "127.0.0.1"
        || h == format!("127.0.0.1:{p}")
        || h == "localhost"
        || h == format!("localhost:{p}")
        || h == "[::1]"
        || h == format!("[::1]:{p}")
}

fn extract_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

static TOKEN_COUNTER: AtomicU64 = AtomicU64::new(1);

fn generate_token_128_hex() -> String {
    let mut bytes = [0u8; 16];
    let filled_os = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .is_ok();
    if !filled_os {
        let mut hasher = Sha256::new();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed);
        hasher.update(nanos.to_le_bytes());
        hasher.update(std::process::id().to_le_bytes());
        hasher.update(seq.to_le_bytes());
        let digest = hasher.finalize();
        bytes.copy_from_slice(&digest[..16]);
    }
    let mut hex = String::with_capacity(32);
    for b in bytes {
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}
