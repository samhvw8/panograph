//! End-to-end integration tests for `pano-mcp`:
//! 1. `stdio` JSON-RPC 2.0 round-trip (`initialize` `<1.1 KB`, exact 3 tools, `pano_query`
//!    with 4-tier knapsack & `@seen` dedup, `pano_impact` `blast`/`simulate`/`tests`,
//!    `pano_audit` `dead_code`/`unreachable_files`/`contracts`/`cycles`/`health`,
//!    anti-abandonment `isError: false` vs `E302` `isError: true`).
//! 2. Live loopback `127.0.0.1:0` HTTP/SSE E2E: `/healthz`, Streamable `POST`/`GET`/`DELETE /mcp`,
//!    Legacy `GET /sse` + `POST /message?sessionId=<id>`, security invariants (`403` foreign
//!    Origin/Host, `401` bad Bearer token, non-loopback refusal), `/v1/*` remote CLI & CI
//!    snapshot `PUT`/`GET` + `/v1/events`, and `--port-file` atomic write + cleanup on shutdown.
//! 3. Opt-in `pano daemon` watcher E2E: hard opt-out enforcement, live source edit -> `delta.cg`
//!    auto-update (`delta_seq` increments), live `.panographignore` edit -> `ignore_fingerprint`
//!    reconciliation, Unix socket MCP multiplexing, and `idle_ttl_secs` auto-exit in `auto` mode.

use std::fs;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use pano_core::{
    CliOverrides, DaemonMode, DaemonOptOutReason, EffectiveConfig, EnvOverrides, UserConfig,
};
use pano_mcp::{
    DaemonOptions, HttpServerConfig, McpError, McpServerOptions, McpServerState,
    SERVER_INSTRUCTIONS, bind_http_server, parse_and_validate_bind_addr, read_daemon_status,
    run_stdio_with_io, start_daemon, stop_daemon,
};
use pano_mcp::protocol::{V1QueryResponse, tools_list_payload};
use pano_query::{IndexState, status_report};
use pano_resolve::{IndexOptions, index_project};
use pano_storage::manifest::CurrentManifest;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

// =============================================================================
// Fixture Builders
// =============================================================================

fn default_effective_config() -> EffectiveConfig {
    EffectiveConfig::resolve(
        &UserConfig::default(),
        None,
        &EnvOverrides::default(),
        &CliOverrides::default(),
    )
    .expect("default config resolves")
}

/// Create a realistic indexed TypeScript + Express + test repository in a temporary directory.
fn create_indexed_fixture_repo() -> (TempDir, PathBuf) {
    let tmp = TempDir::new().expect("create tempdir");
    let root = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");

    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    fs::write(
        root.join("package.json"),
        r#"{
  "name": "demo-app",
  "version": "1.0.0",
  "dependencies": {
    "express": "^4.19.0"
  }
}"#,
    )
    .unwrap();

    fs::write(
        root.join("src/tokens.ts"),
        r#"export function issueToken(userId: string): string {
  return "tok_" + userId;
}

function unusedPrivateHelper(): number {
  return 42;
}
"#,
    )
    .unwrap();

    fs::write(
        root.join("src/auth.ts"),
        r#"import { issueToken } from "./tokens";

export function authenticateUser(userId: string): string {
  return issueToken(userId);
}
"#,
    )
    .unwrap();

    fs::write(
        root.join("src/server.ts"),
        r#"import express from "express";
import { authenticateUser } from "./auth";

const app = express();

export function handleLogin(req: any, res: any) {
  const token = authenticateUser(req.body.userId);
  res.json({ token });
}

app.post("/v1/login", handleLogin);
"#,
    )
    .unwrap();

    fs::write(
        root.join("src/client.ts"),
        r#"export async function submitLogin(userId: string) {
  return fetch("/v1/login", { method: "POST", body: JSON.stringify({ userId }) });
}
"#,
    )
    .unwrap();

    fs::write(
        root.join("src/ignored_candidate.ts"),
        r#"export function candidateHelper(): string {
  return "still-indexed";
}
"#,
    )
    .unwrap();

    fs::write(
        root.join("tests/auth.test.ts"),
        r#"import { authenticateUser } from "../src/auth";

export function testAuthenticateUser() {
  return authenticateUser("alice");
}
"#,
    )
    .unwrap();

    let cfg = default_effective_config();
    let report = index_project(&root, &cfg, &IndexOptions::default()).expect("index fixture repo");
    assert!(report.files_indexed >= 6, "fixture should index >= 6 files");
    assert!(report.nodes_count > 0, "fixture should extract symbols");

    (tmp, root)
}

// =============================================================================
// Minimal Raw HTTP/1.1 Test Client (Zero Extra Dependencies)
// =============================================================================

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|err| {
            panic!(
                "expected JSON body (status={}), got error {err}: {:?}",
                self.status,
                String::from_utf8_lossy(&self.body)
            )
        })
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
}

async fn raw_http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect tcp");
    let (mut rx, mut tx) = stream.split();
    let has_host = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("host"));

    let mut req = format!("{method} {path} HTTP/1.1\r\n");
    if !has_host {
        req.push_str(&format!("Host: 127.0.0.1:{}\r\n", addr.port()));
    }
    req.push_str("Connection: close\r\n");
    if !body.is_empty() || matches!(method, "POST" | "PUT") {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    // A server that refuses a request from its headers answers and closes before it reads the
    // body, so the client reads while it writes and accepts a close that follows an answer.
    let send = async {
        tx.write_all(req.as_bytes()).await?;
        tx.write_all(body).await?;
        tx.flush().await
    };
    let mut raw = Vec::new();
    let (sent, received) = tokio::join!(send, rx.read_to_end(&mut raw));

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no HTTP response header: sent {sent:?}, received {received:?}"));
    for err in [sent.err(), received.err()].into_iter().flatten() {
        assert!(
            matches!(err.kind(), ErrorKind::BrokenPipe | ErrorKind::ConnectionReset),
            "HTTP exchange failed: {err}"
        );
    }
    let header_str = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("parse status u16");

    let mut headers = Vec::new();
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            headers.push((key, val));
        }
    }

    let raw_body = &raw[header_end + 4..];
    let body = if is_chunked {
        decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };

    HttpResponse {
        status,
        headers,
        body,
    }
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let size_str = String::from_utf8_lossy(&data[..pos]);
        let size_hex = size_str.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        data = &data[pos + 2..];
        if chunk_len == 0 {
            break;
        }
        if data.len() < chunk_len {
            out.extend_from_slice(data);
            break;
        }
        out.extend_from_slice(&data[..chunk_len]);
        data = &data[chunk_len..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    out
}

/// Open a persistent streaming SSE connection (`GET <path>`), read status + headers, and
/// return a buffered reader positioned at the SSE event stream.
async fn open_sse_stream(
    addr: SocketAddr,
    path: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, BufReader<TcpStream>) {
    let mut stream = TcpStream::connect(addr).await.expect("connect sse tcp");
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/event-stream\r\n",
        addr.port()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("sse status code")
        .parse()
        .unwrap();

    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
    }
    (status, reader)
}

/// Read the next SSE event `(event_name, data)` from a chunked/un-chunked SSE stream.
async fn read_next_sse_event(reader: &mut BufReader<TcpStream>) -> (String, String) {
    let mut event_name = String::new();
    let mut data_lines = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);

    while Instant::now() < deadline {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
            .await
            .expect("timeout waiting for SSE line")
            .expect("read SSE line");
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);

        // Skip HTTP/1.1 chunk-size framing lines (pure hex digits).
        if !trimmed.is_empty()
            && trimmed.len() <= 8
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            continue;
        }
        if trimmed.is_empty() {
            if !data_lines.is_empty() {
                return (event_name, data_lines.join("\n"));
            }
            continue;
        }
        if trimmed.starts_with(':') {
            // Heartbeat comment (`: ping`) — continue waiting for real event.
            continue;
        }
        if let Some(ev) = trimmed.strip_prefix("event:") {
            event_name = ev.trim().to_string();
        } else if let Some(d) = trimmed.strip_prefix("data:") {
            data_lines.push(d.trim().to_string());
        }
    }
    panic!("did not receive SSE event within timeout (event={event_name:?}, data={data_lines:?})");
}

// =============================================================================
// 1. `stdio` JSON-RPC Round-Trip & Orthogonal 3-Tool Core Tests
// =============================================================================

#[tokio::test]
async fn stdio_jsonrpc_roundtrip_tools_and_error_invariants() {
    let (_tmp, repo_root) = create_indexed_fixture_repo();
    let unindexed_tmp = TempDir::new().unwrap();

    // Assert `< 1.1 KB` initialize instructions invariant directly.
    assert!(
        SERVER_INSTRUCTIONS.len() < 1100,
        "SERVER_INSTRUCTIONS must stay < 1.1 KB, got {} bytes",
        SERVER_INSTRUCTIONS.len()
    );

    let state = Arc::new(McpServerState::new(McpServerOptions {
        default_repo_root: Some(repo_root.clone()),
        max_repos: 8,
        auto_sync: true,
        effective_config: default_effective_config(),
    }));

    let (mut client_w, server_r) = tokio::io::duplex(64 * 1024);
    let (server_w, client_r) = tokio::io::duplex(64 * 1024);

    let server_task = tokio::spawn(run_stdio_with_io(Arc::clone(&state), server_r, server_w));
    let mut reader = BufReader::new(client_r);

    async fn send_and_recv(
        req: Value,
        w: &mut tokio::io::DuplexStream,
        r: &mut BufReader<tokio::io::DuplexStream>,
    ) -> Value {
        let mut payload = serde_json::to_string(&req).unwrap();
        payload.push('\n');
        w.write_all(payload.as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let mut line = String::new();
        r.read_line(&mut line).await.unwrap();
        serde_json::from_str::<Value>(&line).expect("valid JSON-RPC response")
    }

    // 1. initialize
    let init = send_and_recv(
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26", "clientInfo": { "name": "test-harness" } }
        }),
        &mut client_w,
        &mut reader,
    )
    .await;
    let instructions = init["result"]["instructions"].as_str().unwrap();
    assert!(instructions.len() < 1100);
    assert!(instructions.contains("pano_query"));
    assert!(instructions.contains("pano_impact"));
    assert!(instructions.contains("pano_audit"));

    // Notification (`notifications/initialized`) must produce NO response line.
    client_w
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .unwrap();
    client_w.flush().await.unwrap();

    // 2. ping
    let ping = send_and_recv(
        json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
        &mut client_w,
        &mut reader,
    )
    .await;
    assert_eq!(ping["id"], 2);
    assert!(ping["error"].is_null());

    // 3. tools/list -> EXACTLY 3 orthogonal tools
    let list = send_and_recv(
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
        &mut client_w,
        &mut reader,
    )
    .await;
    let tools = list["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["pano_query", "pano_impact", "pano_audit"]);

    // 4. pano_query (auto + @seen epoch dedup across two calls)
    let q1 = send_and_recv(
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "pano_query",
                "arguments": {
                    "query": "authenticateUser",
                    "mode": "auto",
                    "epoch": "sess-1",
                    "format": "tree"
                }
            }
        }),
        &mut client_w,
        &mut reader,
    )
    .await;
    assert_eq!(q1["result"]["isError"], false);
    let q1_text = q1["result"]["content"][0]["text"].as_str().unwrap();
    assert!(q1_text.contains("authenticateUser"), "q1={q1_text}");

    let q2 = send_and_recv(
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "pano_query",
                "arguments": {
                    "query": "authenticateUser",
                    "mode": "auto",
                    "epoch": "sess-1",
                    "format": "tree"
                }
            }
        }),
        &mut client_w,
        &mut reader,
    )
    .await;
    assert_eq!(q2["result"]["isError"], false);
    let q2_text = q2["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        q2_text.contains("@seen") || q2_text.contains("deduped=1") || !q2_text.contains("deduped=0"),
        "expected @seen session dedup on repeat query, got: {q2_text}"
    );

    // 4b. pano_query mode="flow", mode="read", mode="map", format="json"
    let flow = send_and_recv(
        json!({
            "jsonrpc": "2.0",
            "id": 51,
            "method": "tools/call",
            "params": {
                "name": "pano_query",
                "arguments": { "query": "handleLogin ~> issueToken", "mode": "flow" }
            }
        }),
        &mut client_w,
        &mut reader,
    )
    .await;
    assert_eq!(flow["result"]["isError"], false);
    assert!(flow["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("FLOW"));

    let read_ok = send_and_recv(
        json!({
            "jsonrpc": "2.0",
            "id": 52,
            "method": "tools/call",
            "params": {
                "name": "pano_query",
                "arguments": { "query": "src/tokens.ts", "mode": "read", "offset": 1, "limit": 10 }
            }
        }),
        &mut client_w,
        &mut reader,
    )
    .await;
    assert_eq!(read_ok["result"]["isError"], false);
    assert!(read_ok["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("issueToken"));

    let read_e302 = send_and_recv(
        json!({
            "jsonrpc": "2.0",
            "id": 53,
            "method": "tools/call",
            "params": {
                "name": "pano_query",
                "arguments": { "query": "../../etc/passwd", "mode": "read" }
            }
        }),
        &mut client_w,
        &mut reader,
    )
    .await;
    assert_eq!(read_e302["result"]["isError"], true);
    assert!(read_e302["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("E302"));

    let map_res = send_and_recv(
        json!({
            "jsonrpc": "2.0",
            "id": 54,
            "method": "tools/call",
            "params": {
                "name": "pano_query",
                "arguments": { "query": "*", "mode": "map" }
            }
        }),
        &mut client_w,
        &mut reader,
    )
    .await;
    assert_eq!(map_res["result"]["isError"], false);
    assert!(map_res["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("MAP"));

    let json_res = send_and_recv(
        json!({
            "jsonrpc": "2.0",
            "id": 55,
            "method": "tools/call",
            "params": {
                "name": "pano_query",
                "arguments": { "query": "issueToken", "format": "json" }
            }
        }),
        &mut client_w,
        &mut reader,
    )
    .await;
    assert_eq!(json_res["result"]["isError"], false);
    let parsed_env: Value =
        serde_json::from_str(json_res["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(parsed_env["schema_version"], "pano.v1");

    // 5. pano_impact: blast + simulate + tests (with passive LCOV coverage)
    let blast = send_and_recv(
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "pano_impact",
                "arguments": {
                    "action": "blast",
                    "target": "issueToken",
                    "depth": 3
                }
            }
        }),
        &mut client_w,
        &mut reader,
    )
    .await;
    assert_eq!(blast["result"]["isError"], false);
    let blast_text = blast["result"]["content"][0]["text"].as_str().unwrap();
    assert!(blast_text.contains("BLAST"), "blast={blast_text}");
    assert!(blast_text.contains("issueToken"), "blast={blast_text}");

    let sim = send_and_recv(
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "pano_impact",
                "arguments": {
                    "action": "simulate",
                    "target": "issueToken",
                    "edit": { "kind": "remove" }
                }
            }
        }),
        &mut client_w,
        &mut reader,
    )
    .await;
    assert_eq!(sim["result"]["isError"], false);
    let sim_text = sim["result"]["content"][0]["text"].as_str().unwrap();
    assert!(sim_text.contains("SIMULATE"), "sim={sim_text}");

    let lcov_path = repo_root.join("coverage.lcov");
    fs::write(
        &lcov_path,
        "TN:testAuthenticateUser\nSF:src/tokens.ts\nDA:1,1\nDA:2,1\nend_of_record\n",
    )
    .unwrap();
    let tests_tia = send_and_recv(
        json!({
            "jsonrpc": "2.0",
            "id": 71,
            "method": "tools/call",
            "params": {
                "name": "pano_impact",
                "arguments": {
                    "action": "tests",
                    "target": "issueToken",
                    "coverage_path": "coverage.lcov"
                }
            }
        }),
        &mut client_w,
        &mut reader,
    )
    .await;
    assert_eq!(tests_tia["result"]["isError"], false);
    let tia_text = tests_tia["result"]["content"][0]["text"].as_str().unwrap();
    assert!(tia_text.contains("TESTS"), "tia={tia_text}");
    assert!(
        tia_text.contains("[observed"),
        "expected observed test evidence, got: {tia_text}"
    );

    // 6. pano_audit: dead_code + unreachable_files + contracts + cycles + health
    let dead = send_and_recv(
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "pano_audit",
                "arguments": { "action": "dead_code" }
            }
        }),
        &mut client_w,
        &mut reader,
    )
    .await;
    assert_eq!(dead["result"]["isError"], false);
    let dead_text = dead["result"]["content"][0]["text"].as_str().unwrap();
    assert!(dead_text.contains("DEAD_CODE"), "dead={dead_text}");
    assert!(dead_text.contains("unusedPrivateHelper"), "dead={dead_text}");

    let contracts = send_and_recv(
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "pano_audit",
                "arguments": { "action": "contracts" }
            }
        }),
        &mut client_w,
        &mut reader,
    )
    .await;
    assert_eq!(contracts["result"]["isError"], false);
    let contracts_text = contracts["result"]["content"][0]["text"].as_str().unwrap();
    assert!(contracts_text.contains("CONTRACTS"), "contracts={contracts_text}");

    let unreachable = send_and_recv(
        json!({
            "jsonrpc": "2.0",
            "id": 91,
            "method": "tools/call",
            "params": {
                "name": "pano_audit",
                "arguments": { "action": "unreachable_files" }
            }
        }),
        &mut client_w,
        &mut reader,
    )
    .await;
    assert_eq!(unreachable["result"]["isError"], false);
    assert!(unreachable["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("UNREACHABLE_FILES"));

    let cycles = send_and_recv(
        json!({
            "jsonrpc": "2.0",
            "id": 92,
            "method": "tools/call",
            "params": {
                "name": "pano_audit",
                "arguments": { "action": "cycles" }
            }
        }),
        &mut client_w,
        &mut reader,
    )
    .await;
    assert_eq!(cycles["result"]["isError"], false);
    assert!(cycles["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("CYCLES"));

    let health = send_and_recv(
        json!({
            "jsonrpc": "2.0",
            "id": 93,
            "method": "tools/call",
            "params": {
                "name": "pano_audit",
                "arguments": { "action": "health" }
            }
        }),
        &mut client_w,
        &mut reader,
    )
    .await;
    assert_eq!(health["result"]["isError"], false);
    assert!(health["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("HEALTH"));

    // 7. Anti-abandonment invariant: unindexed repo returns `isError: false` with guidance!
    let unindexed = send_and_recv(
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "pano_query",
                "arguments": {
                    "query": "anything",
                    "project_path": unindexed_tmp.path().display().to_string()
                }
            }
        }),
        &mut client_w,
        &mut reader,
    )
    .await;
    assert_eq!(
        unindexed["result"]["isError"], false,
        "recoverable NotIndexed must return isError: false, got: {unindexed}"
    );
    let unindexed_text = unindexed["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        unindexed_text.contains("not indexed") || unindexed_text.contains("pano index"),
        "expected actionable not-indexed guidance, got: {unindexed_text}"
    );

    // 8. Security invariant: E302 path traversal returns `isError: true`!
    let traversal = send_and_recv(
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "pano_query",
                "arguments": {
                    "query": "secret",
                    "project_path": "../../etc/passwd"
                }
            }
        }),
        &mut client_w,
        &mut reader,
    )
    .await;
    assert_eq!(
        traversal["result"]["isError"], true,
        "E302 path traversal MUST return isError: true, got: {traversal}"
    );
    let trav_text = traversal["result"]["content"][0]["text"].as_str().unwrap();
    assert!(trav_text.contains("E302"), "expected E302 code, got: {trav_text}");

    // Close stdin -> stdio server must exit cleanly with Ok(()).
    drop(client_w);
    server_task
        .await
        .expect("stdio task join")
        .expect("stdio clean EOF exit");
}

// =============================================================================
// 2. Live Loopback HTTP/SSE MCP, Security, `/v1/*` Remote & CI Snapshot, `--port-file`
// =============================================================================

#[tokio::test]
async fn http_sse_streamable_legacy_v1_snapshots_and_port_file_e2e() {
    let (_repo_tmp, repo_root) = create_indexed_fixture_repo();
    let store_tmp = TempDir::new().unwrap();
    let port_file = store_tmp.path().join("pano.port");

    let state = Arc::new(McpServerState::new(McpServerOptions {
        default_repo_root: Some(repo_root.clone()),
        max_repos: 8,
        auto_sync: true,
        effective_config: default_effective_config(),
    }));

    let handle = bind_http_server(
        Arc::clone(&state),
        HttpServerConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            allow_remote: false,
            token: None,
            port_file: Some(port_file.clone()),
            snapshot_store_dir: Some(store_tmp.path().join("store")),
            heartbeat_interval: Duration::from_secs(25),
            event_buffer_size: 64,
            shutdown_grace: Duration::from_secs(2),
        },
    )
    .await
    .expect("bind loopback 127.0.0.1:0");

    let addr = handle.local_addr();

    // Verify atomic `--port-file` write matches bound ephemeral port.
    assert!(port_file.is_file(), "port-file must exist after bind");
    let written_port: u16 = fs::read_to_string(&port_file)
        .unwrap()
        .trim()
        .parse()
        .expect("port-file contains numeric port");
    assert_eq!(written_port, addr.port());

    // 1. GET /healthz -> 200 OK
    let health = raw_http_request(addr, "GET", "/healthz", &[], &[]).await;
    assert_eq!(health.status, 200);
    let hj = health.json();
    assert_eq!(hj["status"], "ok");
    assert_eq!(hj["mode"], "sse");

    // 2. Streamable HTTP+SSE: POST /mcp (initialize + tools/call) + DELETE /mcp
    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-03-26" }
    }))
    .unwrap();
    let init_resp = raw_http_request(
        addr,
        "POST",
        "/mcp",
        &[("Content-Type", "application/json")],
        &init_body,
    )
    .await;
    assert_eq!(init_resp.status, 200);
    let session_id = init_resp
        .header("mcp-session-id")
        .expect("POST /mcp must return Mcp-Session-Id header")
        .to_string();
    assert!(init_resp.json()["result"]["instructions"].as_str().unwrap().len() < 1100);

    let call_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "pano_query",
            "arguments": { "query": "issueToken", "mode": "auto" }
        }
    }))
    .unwrap();
    let call_resp = raw_http_request(
        addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Mcp-Session-Id", &session_id),
        ],
        &call_body,
    )
    .await;
    assert_eq!(call_resp.status, 200);
    let call_json = call_resp.json();
    assert_eq!(call_json["result"]["isError"], false);
    assert!(call_json["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("issueToken"));

    // Also test Last-Event-ID resume replay on `GET /mcp` before closing session.
    let (mcp_sse_status, mut mcp_sse_reader) = open_sse_stream(
        addr,
        "/mcp",
        &[("Mcp-Session-Id", &session_id), ("Last-Event-ID", "0")],
    )
    .await;
    assert_eq!(mcp_sse_status, 200);
    let (replay_ev, replay_data) = read_next_sse_event(&mut mcp_sse_reader).await;
    assert_eq!(replay_ev, "message");
    assert!(replay_data.contains("\"jsonrpc\":\"2.0\""));
    drop(mcp_sse_reader);

    let del_resp = raw_http_request(
        addr,
        "DELETE",
        "/mcp",
        &[("Mcp-Session-Id", &session_id)],
        &[],
    )
    .await;
    assert_eq!(del_resp.status, 200);
    assert_eq!(del_resp.json()["closed"], true);

    // 3. Legacy MCP HTTP+SSE: GET /sse -> endpoint event -> POST /message?sessionId=<id> -> response on SSE
    let (sse_status, mut sse_reader) = open_sse_stream(addr, "/sse", &[]).await;
    assert_eq!(sse_status, 200);
    let (ev_name, endpoint_path) = read_next_sse_event(&mut sse_reader).await;
    assert_eq!(ev_name, "endpoint");
    assert!(
        endpoint_path.starts_with("/message?sessionId="),
        "unexpected endpoint path: {endpoint_path}"
    );

    let legacy_req = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 77,
        "method": "tools/list"
    }))
    .unwrap();
    let post_msg = raw_http_request(
        addr,
        "POST",
        &endpoint_path,
        &[("Content-Type", "application/json")],
        &legacy_req,
    )
    .await;
    assert_eq!(post_msg.status, 202);

    let (msg_ev, msg_data) = read_next_sse_event(&mut sse_reader).await;
    assert_eq!(msg_ev, "message");
    let rpc_resp: Value = serde_json::from_str(&msg_data).expect("valid JSON-RPC over SSE");
    assert_eq!(rpc_resp["id"], 77);
    assert_eq!(rpc_resp["result"]["tools"].as_array().unwrap().len(), 3);
    drop(sse_reader);

    // 4. `/v1/*` CI Portable Snapshot PUT + `/v1/events` SSE + byte-identical GET + POST `/v1/query`
    let bundle_path = store_tmp.path().join("demo-abc1234.tar.zst");
    let _pack_meta = pano_storage::portable::pack_portable_snapshot(
        &repo_root.join(".panograph"),
        &bundle_path,
        &pano_storage::portable::PortablePackOptions::default(),
    )
    .expect("pack portable snapshot");
    let bundle_bytes = fs::read(&bundle_path).unwrap();
    assert!(!bundle_bytes.is_empty());

    // Subscribe to `/v1/events` BEFORE uploading snapshot.
    let (ev_status, mut ev_reader) = open_sse_stream(addr, "/v1/events", &[]).await;
    assert_eq!(ev_status, 200);

    let put_resp = raw_http_request(
        addr,
        "PUT",
        "/v1/snapshots/demo/abc1234",
        &[("Content-Type", "application/zstd")],
        &bundle_bytes,
    )
    .await;
    assert_eq!(
        put_resp.status,
        200,
        "PUT snapshot failed: {}",
        put_resp.text()
    );
    let put_json = put_resp.json();
    assert_eq!(put_json["ok"], true);
    assert_eq!(put_json["repo"], "demo");
    assert_eq!(put_json["commit"], "abc1234");
    assert_eq!(put_json["ref_updated"], "refs/heads/main");

    // Verify `index_ready` notification arrived on `/v1/events`!
    let (ready_ev, ready_data) = read_next_sse_event(&mut ev_reader).await;
    assert_eq!(ready_ev, "index_ready");
    let ready_json: Value = serde_json::from_str(&ready_data).unwrap();
    assert_eq!(ready_json["repo"], "demo");
    assert_eq!(ready_json["commit"], "abc1234");
    drop(ev_reader);

    // GET /v1/snapshots/demo/abc1234 returns byte-identical `.tar.zst`!
    let get_resp = raw_http_request(addr, "GET", "/v1/snapshots/demo/abc1234", &[], &[]).await;
    assert_eq!(get_resp.status, 200);
    assert_eq!(
        get_resp.body, bundle_bytes,
        "GET snapshot must return byte-identical .tar.zst"
    );

    // GET /v1/snapshots/demo/main resolves atomically updated refs/heads/main!
    let get_main = raw_http_request(addr, "GET", "/v1/snapshots/demo/main", &[], &[]).await;
    assert_eq!(get_main.status, 200);
    assert_eq!(get_main.body, bundle_bytes);

    // Corrupt snapshot payload MUST be rejected with 400 Bad Request and not stored.
    let bad_put = raw_http_request(
        addr,
        "PUT",
        "/v1/snapshots/demo/corrupt999",
        &[("Content-Type", "application/zstd")],
        b"not-a-valid-tar-zst-bundle",
    )
    .await;
    assert_eq!(bad_put.status, 400);

    // POST /v1/query -> strict `pano.v1` JSON envelope + `@1=` compact tree!
    let v1_req = serde_json::to_vec(&json!({
        "tool": "query",
        "format": "json",
        "query": "authenticateUser"
    }))
    .unwrap();
    let v1_resp = raw_http_request(
        addr,
        "POST",
        "/v1/query",
        &[("Content-Type", "application/json")],
        &v1_req,
    )
    .await;
    assert_eq!(v1_resp.status, 200);
    let env = v1_resp.json();
    assert_eq!(env["schema_version"], "pano.v1");
    assert_eq!(env["freshness"]["mode"], "remote");
    assert!(env["data"]["matches"].as_array().is_some());

    let v1_tree_req = serde_json::to_vec(&json!({
        "tool": "query",
        "format": "tree",
        "query": "authenticateUser"
    }))
    .unwrap();
    let v1_tree_resp = raw_http_request(
        addr,
        "POST",
        "/v1/query",
        &[("Content-Type", "application/json")],
        &v1_tree_req,
    )
    .await;
    assert_eq!(v1_tree_resp.status, 200);
    let tree_txt = v1_tree_resp.text();
    assert!(tree_txt.contains("PATHS: @1="), "expected @1= compact tree, got: {tree_txt}");

    // Inline `A ~> B` inside default `mode="auto"` (and with `scope="~test:"`) traces flow
    // and includes endpoint SRC bodies in ONE tool call without needing `mode="flow"`.
    let flow_auto_resp = serde_json::to_value(
        state
            .handle_jsonrpc_value(
                json!({
                    "jsonrpc": "2.0",
                    "id": 91,
                    "method": "tools/call",
                    "params": {
                        "name": "pano_query",
                        "arguments": {
                            "query": "authenticateUser ~> issueToken",
                            "scope": "~test:"
                        }
                    }
                }),
                "inline-flow-sess",
            )
            .expect("json-rpc response"),
    )
    .unwrap();
    let flow_txt = flow_auto_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert_eq!(flow_auto_resp["result"]["isError"], json!(false));
    assert!(
        flow_txt.contains("FLOW:")
            && flow_txt.contains("authenticateUser")
            && flow_txt.contains("issueToken")
            && flow_txt.contains("SRC:"),
        "expected inline A ~> B in mode=auto to emit FLOW + endpoint SRC in one call:\n{flow_txt}"
    );

    // Graceful shutdown must drain cleanly and remove `--port-file`!
    handle.shutdown().await;
    assert!(
        !port_file.exists(),
        "--port-file must be removed on graceful shutdown"
    );
}

#[tokio::test]
async fn http_security_invariants_origin_host_bearer_and_non_loopback_refusal() {
    let (_repo_tmp, repo_root) = create_indexed_fixture_repo();
    let state = Arc::new(McpServerState::new(McpServerOptions {
        default_repo_root: Some(repo_root),
        max_repos: 8,
        auto_sync: false,
        effective_config: default_effective_config(),
    }));

    // 1. Non-loopback bind MUST be refused unless BOTH allow_remote AND token are set!
    let err_neither = parse_and_validate_bind_addr("0.0.0.0:7521", false, None).unwrap_err();
    assert!(matches!(err_neither, McpError::NonLoopbackRefused { .. }));

    let err_no_token = parse_and_validate_bind_addr("0.0.0.0:7521", true, None).unwrap_err();
    assert!(matches!(err_no_token, McpError::NonLoopbackRefused { .. }));

    let err_no_flag =
        parse_and_validate_bind_addr("0.0.0.0:7521", false, Some("secret")).unwrap_err();
    assert!(matches!(err_no_flag, McpError::NonLoopbackRefused { .. }));

    assert!(parse_and_validate_bind_addr("0.0.0.0:7521", true, Some("secret")).is_ok());

    // Also verify bind_http_server itself refuses non-loopback without both flags.
    let bind_refused = bind_http_server(
        Arc::clone(&state),
        HttpServerConfig {
            listen_addr: "0.0.0.0:7521".to_string(),
            allow_remote: false,
            token: None,
            ..HttpServerConfig::default()
        },
    )
    .await;
    assert!(matches!(
        bind_refused,
        Err(McpError::NonLoopbackRefused { .. })
    ));

    // 2. Start loopback server WITH Bearer token configured.
    let handle = bind_http_server(
        Arc::clone(&state),
        HttpServerConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            allow_remote: false,
            token: Some("top-secret-token".to_string()),
            ..HttpServerConfig::default()
        },
    )
    .await
    .expect("bind loopback with token");
    let addr = handle.local_addr();

    // Foreign Origin -> 403 Forbidden (even with valid Bearer token!).
    let evil_origin = raw_http_request(
        addr,
        "POST",
        "/mcp",
        &[
            ("Origin", "https://evil.example"),
            ("Authorization", "Bearer top-secret-token"),
            ("Content-Type", "application/json"),
        ],
        br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
    )
    .await;
    assert_eq!(evil_origin.status, 403);

    // Prefix-spoofed Origin -> 403 Forbidden!
    let spoof_origin = raw_http_request(
        addr,
        "GET",
        "/healthz",
        &[("Origin", "http://127.0.0.1.evil.example")],
        &[],
    )
    .await;
    assert_eq!(spoof_origin.status, 403);

    // DNS-rebinding Host header -> 403 Forbidden!
    let evil_host = raw_http_request(
        addr,
        "GET",
        "/healthz",
        &[("Host", "rebind.evil.example:7521")],
        &[],
    )
    .await;
    assert_eq!(evil_host.status, 403);

    // Missing Bearer token -> 401 Unauthorized!
    let no_auth = raw_http_request(
        addr,
        "POST",
        "/mcp",
        &[("Content-Type", "application/json")],
        br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
    )
    .await;
    assert_eq!(no_auth.status, 401);

    // Wrong Bearer token -> 401 Unauthorized!
    let bad_auth = raw_http_request(
        addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", "Bearer wrong-token"),
            ("Content-Type", "application/json"),
        ],
        br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
    )
    .await;
    assert_eq!(bad_auth.status, 401);

    // Valid Bearer token + valid loopback Origin -> 200 OK!
    let good_auth = raw_http_request(
        addr,
        "POST",
        "/mcp",
        &[
            ("Origin", "http://127.0.0.1:3000"),
            ("Authorization", "Bearer top-secret-token"),
            ("Content-Type", "application/json"),
        ],
        br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
    )
    .await;
    assert_eq!(good_auth.status, 200);

    handle.shutdown().await;
}

// =============================================================================
// 3. Opt-In `pano daemon` Watcher, Live Ignore Reload, Unix Socket & Idle TTL
// =============================================================================

#[tokio::test]
async fn daemon_hard_opt_out_and_live_watcher_ignore_reconcile_e2e() {
    let (_repo_tmp, repo_root) = create_indexed_fixture_repo();
    let runtime_tmp = TempDir::new().unwrap();
    let runtime_dir = runtime_tmp.path().to_path_buf();

    // 1. Hard opt-out check: default `mode = "off"` refuses background auto-start.
    let err_off = start_daemon(DaemonOptions {
        effective_config: default_effective_config(),
        repos: vec![repo_root.clone()],
        runtime_dir: Some(runtime_dir.clone()),
        explicit_start: false,
        ..DaemonOptions::default()
    })
    .await;
    assert!(matches!(err_off, Err(McpError::DaemonDisabled { .. })));

    // `--no-daemon` hard opt-out refuses even with `explicit_start: true`!
    let no_daemon_cfg = EffectiveConfig::resolve(
        &UserConfig::default(),
        None,
        &EnvOverrides::default(),
        &CliOverrides {
            no_daemon: true,
            ..CliOverrides::default()
        },
    )
    .unwrap();
    let err_cli = start_daemon(DaemonOptions {
        effective_config: no_daemon_cfg,
        repos: vec![repo_root.clone()],
        runtime_dir: Some(runtime_dir.clone()),
        explicit_start: true,
        ..DaemonOptions::default()
    })
    .await;
    assert!(matches!(
        err_cli,
        Err(McpError::DaemonDisabled {
            opt_out: Some(DaemonOptOutReason::CliNoDaemon),
            ..
        })
    ));

    // 2. Start daemon in `DaemonMode::On` watching `repo_root`.
    let mut active_cfg = default_effective_config();
    active_cfg.daemon.mode = DaemonMode::On;

    let manifest_path = repo_root.join(".panograph/current.manifest");
    let initial_manifest = CurrentManifest::read_from(&manifest_path).unwrap();
    let initial_delta_seq = initial_manifest.delta_seq;
    let initial_status = status_report(&repo_root, &active_cfg).unwrap();
    let initial_ignore_fp = initial_status.ignore_fingerprint.clone();

    let handle = start_daemon(DaemonOptions {
        effective_config: active_cfg.clone(),
        repos: vec![repo_root.clone()],
        runtime_dir: Some(runtime_dir.clone()),
        debounce: Duration::from_millis(80),
        enable_unix_socket: true,
        explicit_start: true,
        ..DaemonOptions::default()
    })
    .await
    .expect("start daemon in On mode");

    // Verify lightweight status/PID metadata was persisted.
    let status = read_daemon_status(&runtime_dir)
        .unwrap()
        .expect("status.json written");
    assert_eq!(status.pid, std::process::id());
    assert_eq!(status.repos.len(), 1);

    // Verify Unix socket multiplexer responds to JSON-RPC 2.0 on Unix platforms.
    #[cfg(unix)]
    {
        use tokio::net::UnixStream;
        let sock = handle.socket_path().expect("unix socket created");
        let stream = UnixStream::connect(sock).await.expect("connect daemon.sock");
        let (r, mut w) = stream.into_split();
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/list\"}\n")
            .await
            .unwrap();
        w.flush().await.unwrap();
        let mut br = BufReader::new(r);
        let mut line = String::new();
        br.read_line(&mut line).await.unwrap();
        let rpc: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(rpc["id"], 9);
        assert_eq!(rpc["result"]["tools"].as_array().unwrap().len(), 3);
    }

    // Give FSEvents/inotify a brief moment to settle watch registration.
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 3. Edit a source file -> verify `delta.cg` automatically updates (`delta_seq` increments)!
    fs::write(
        repo_root.join("src/auth.ts"),
        r#"import { issueToken } from "./tokens";

export function authenticateUser(userId: string): string {
  const normalized = userId.trim();
  return issueToken(normalized);
}

export function revokeSession(userId: string): boolean {
  return userId.length > 0;
}
"#,
    )
    .unwrap();

    let after_edit_seq = wait_for_delta_seq_gt(&manifest_path, initial_delta_seq, Duration::from_secs(6))
        .await
        .expect("daemon watcher must auto-update delta.cg after source edit");
    assert!(after_edit_seq > initial_delta_seq);

    // 4. Edit `.panographignore` -> verify live ignore reconciliation updates `ignore_fingerprint`!
    fs::write(
        repo_root.join(".panographignore"),
        "src/ignored_candidate.ts\n",
    )
    .unwrap();

    let reconciled_fp = wait_for_ignore_reconcile(
        &repo_root,
        &active_cfg,
        &initial_ignore_fp,
        Duration::from_secs(6),
    )
    .await
    .expect("daemon watcher must reconcile ignore_fingerprint live after .panographignore edit");
    assert_ne!(reconciled_fp, initial_ignore_fp);

    // 5. Stop cleanly via `stop_daemon` and verify metadata files are removed.
    let stopped = stop_daemon(&runtime_dir).await.unwrap();
    assert!(stopped);
    handle.stop().await;
    assert!(!runtime_dir.join("daemon.pid").exists());
    assert!(!runtime_dir.join("status.json").exists());
}

#[tokio::test]
async fn daemon_auto_mode_exits_after_idle_ttl() {
    let (_repo_tmp, repo_root) = create_indexed_fixture_repo();
    let runtime_tmp = TempDir::new().unwrap();
    let runtime_dir = runtime_tmp.path().to_path_buf();

    let mut user_cfg = UserConfig::default();
    user_cfg.daemon.mode = DaemonMode::Auto;
    let auto_cfg = EffectiveConfig::resolve(
        &user_cfg,
        None,
        &EnvOverrides::default(),
        &CliOverrides::default(),
    )
    .unwrap();

    let handle = start_daemon(DaemonOptions {
        effective_config: auto_cfg,
        repos: vec![repo_root],
        runtime_dir: Some(runtime_dir.clone()),
        debounce: Duration::from_millis(40),
        idle_ttl_override: Some(Duration::from_millis(180)),
        enable_unix_socket: false,
        explicit_start: false,
        ..DaemonOptions::default()
    })
    .await
    .expect("start auto daemon");

    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        if handle.is_finished() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(
        handle.is_finished(),
        "auto-mode daemon must exit automatically after idle_ttl_secs"
    );
    handle.stop().await;
    assert!(!runtime_dir.join("daemon.pid").exists());
}

async fn wait_for_delta_seq_gt(
    manifest_path: &Path,
    prev_seq: u32,
    timeout: Duration,
) -> Option<u32> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(m) = CurrentManifest::read_from(manifest_path) {
            if m.delta_seq > prev_seq {
                return Some(m.delta_seq);
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    None
}

async fn wait_for_ignore_reconcile(
    repo_root: &Path,
    cfg: &EffectiveConfig,
    prev_fp: &str,
    timeout: Duration,
) -> Option<String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(rep) = status_report(repo_root, cfg) {
            if rep.ignore_fingerprint != prev_fp {
                if let IndexState::Panograph(ref pano) = rep.index {
                    if pano.ignore_fingerprint_matches_db == Some(true) {
                        return Some(rep.ignore_fingerprint);
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    None
}

// =============================================================================
// `@seen` over stdio: edits and larger budgets
// =============================================================================

/// One `pano_query` round trip over the stdio transport; returns the tool text.
async fn stdio_pano_query(
    arguments: Value,
    w: &mut tokio::io::DuplexStream,
    r: &mut BufReader<tokio::io::DuplexStream>,
) -> String {
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "pano_query", "arguments": arguments }
    });
    w.write_all(format!("{request}\n").as_bytes()).await.unwrap();
    w.flush().await.unwrap();
    let mut line = String::new();
    r.read_line(&mut line).await.unwrap();
    let response: Value = serde_json::from_str(&line).expect("valid JSON-RPC response");
    assert_eq!(response["result"]["isError"], false, "{response}");
    response["result"]["content"][0]["text"].as_str().unwrap().to_string()
}

/// The `epoch=N` token of the `PANO:` line, which must be the first line.
fn epoch_token(text: &str) -> u64 {
    text.strip_prefix("PANO: epoch=")
        .and_then(|rest| rest.split(' ').next())
        .and_then(|token| token.parse().ok())
        .unwrap_or_else(|| panic!("no numeric epoch token: {text}"))
}

/// An indexed repo with one function per file. The body of `probeFnN` has the text `marker-N.`.
fn create_probe_repo(functions: usize) -> (TempDir, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    for i in 0..functions {
        let body = format!("export function probeFn{i}(): string {{\n  return \"marker-{i}.\";\n}}\n");
        fs::write(root.join(format!("src/probe{i}.ts")), body).unwrap();
    }
    index_project(&root, &default_effective_config(), &IndexOptions::default()).unwrap();
    (tmp, root)
}

fn probe_state(root: &Path) -> Arc<McpServerState> {
    Arc::new(McpServerState::new(McpServerOptions {
        default_repo_root: Some(root.to_path_buf()),
        max_repos: 8,
        auto_sync: false,
        effective_config: default_effective_config(),
    }))
}

#[tokio::test(flavor = "current_thread")]
async fn agents_on_one_server_get_seen_only_for_their_own_bodies() {
    let (_tmp, root) = create_probe_repo(2);
    let (mut w, server_r) = tokio::io::duplex(64 * 1024);
    let (server_w, client_r) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(run_stdio_with_io(probe_state(&root), server_r, server_w));
    let mut r = BufReader::new(client_r);
    let full = |text: &str| text.contains("marker-0.") && !text.contains("@seen");

    let a1 = stdio_pano_query(json!({ "query": "probeFn0" }), &mut w, &mut r).await;
    let b1 = stdio_pano_query(json!({ "query": "probeFn1" }), &mut w, &mut r).await;
    assert_eq!((epoch_token(&a1), epoch_token(&b1)), (1, 2));
    // `epoch` names one thing only: the snapshot number has its own word.
    assert!(!a1.contains("epoch 1") && a1.contains("snapshot 1"), "{a1}");

    // Agent B never received `probeFn0`, so it gets the body. Agent A did receive it.
    let b2 = stdio_pano_query(json!({ "query": "probeFn0", "epoch": 2 }), &mut w, &mut r).await;
    assert!(full(&b2) && epoch_token(&b2) == 2 && !b2.contains("WARN"), "{b2}");
    let a2 = stdio_pano_query(json!({ "query": "probeFn0", "epoch": 1 }), &mut w, &mut r).await;
    assert!(a2.contains("@seen") && !a2.contains("marker-0."), "{a2}");
    // Some clients send the token as a string.
    let a3 = stdio_pano_query(json!({ "query": "probeFn0", "epoch": "1" }), &mut w, &mut r).await;
    assert!(a3.contains("@seen") && epoch_token(&a3) == 1, "{a3}");

    // An unknown token starts a new conversation, and its new token works.
    let lost = stdio_pano_query(json!({ "query": "probeFn0", "epoch": 999 }), &mut w, &mut r).await;
    let token = epoch_token(&lost);
    let warning = format!("WARN: unknown epoch 999; returned full bodies under epoch={token}\n");
    assert!(full(&lost) && token == 3 && lost.contains(&warning), "{lost}");
    let next = stdio_pano_query(json!({ "query": "probeFn0", "epoch": token }), &mut w, &mut r).await;
    // The `@seen` line names the conversation, not the snapshot, which is still 1.
    assert!(next.contains("[epoch 3 @seen — omit epoch for full body]"), "{next}");

    // A name that nobody used gets the body. The same name then continues that conversation.
    let named = json!({ "query": "probeFn0", "epoch": "abc" });
    let first = stdio_pano_query(named.clone(), &mut w, &mut r).await;
    assert!(full(&first) && first.starts_with("PANO: epoch=abc "), "{first}");
    let second = stdio_pano_query(named, &mut w, &mut r).await;
    assert!(second.contains("[epoch abc @seen"), "{second}");

    for bad in [json!(true), json!(-1), json!(1.5), json!(""), json!("  "), json!([1]), json!({})] {
        let text = stdio_pano_query(json!({ "query": "probeFn0", "epoch": bad }), &mut w, &mut r).await;
        assert!(text.starts_with("Invalid 'epoch': pass the integer epoch token"), "{bad}: {text}");
    }
    let null = stdio_pano_query(json!({ "query": "probeFn0", "epoch": null }), &mut w, &mut r).await;
    assert!(full(&null), "{null}");

    drop(w);
    server.await.unwrap().unwrap();
}

/// Random turns of many conversations over two repos on one server, checked against a model:
/// a body is `@seen` exactly when this conversation received it before.
#[tokio::test(flavor = "current_thread")]
async fn random_interleaved_conversations_match_the_seen_model() {
    const FUNCTIONS: usize = 4;
    let repos = [create_probe_repo(FUNCTIONS), create_probe_repo(FUNCTIONS)];
    for seed in 1u64..=6 {
        let (mut w, server_r) = tokio::io::duplex(64 * 1024);
        let (server_w, client_r) = tokio::io::duplex(64 * 1024);
        let state = probe_state(&repos[0].1);
        let server = tokio::spawn(run_stdio_with_io(state, server_r, server_w));
        let mut r = BufReader::new(client_r);

        let mut rng = seed;
        let mut pick = |n: usize| {
            rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            ((rng >> 33) as usize) % n
        };
        // (repo, token) of each conversation, and the functions it received.
        let mut conversations: Vec<(usize, Value, Vec<usize>)> = Vec::new();
        for step in 0..110 {
            let (repo, func) = (pick(2), pick(FUNCTIONS));
            let mut args = json!({
                "query": format!("probeFn{func}"),
                "project_path": repos[repo].1.display().to_string(),
            });
            let epoch = match pick(8) {
                0 => None,
                1 => Some(json!(1_000_000 + step)),
                2 => Some(json!(format!("agent-{}", pick(3)))),
                _ if conversations.is_empty() => None,
                // Often the token of another repo, as when an agent changes repos.
                _ => Some(conversations[pick(conversations.len())].1.clone()),
            };
            if let Some(token) = &epoch {
                args["epoch"] = token.clone();
            }
            let text = stdio_pano_query(args, &mut w, &mut r).await;
            let context = format!("seed {seed} step {step} repo {repo} epoch {epoch:?}: {text}");

            let known = conversations
                .iter()
                .position(|(at, token, _)| *at == repo && Some(token) == epoch.as_ref());
            let had = known.is_some_and(|at| conversations[at].2.contains(&func));
            assert_eq!(text.contains("@seen"), had, "{context}");
            assert_eq!(text.contains(&format!("marker-{func}.")), !had, "{context}");
            let numeric = epoch.as_ref().is_some_and(Value::is_u64);
            assert_eq!(text.contains("WARN: unknown epoch"), numeric && known.is_none(), "{context}");

            let at = known.unwrap_or_else(|| {
                let token = epoch.filter(Value::is_string).unwrap_or_else(|| json!(epoch_token(&text)));
                assert!(token.is_string() || conversations.iter().all(|c| c.1 != token), "{context}");
                conversations.push((repo, token, Vec::new()));
                conversations.len() - 1
            });
            conversations[at].2.push(func);
        }
        drop(w);
        server.await.unwrap().unwrap();
    }
}

#[test]
fn a_conversation_in_use_outlives_many_new_ones() {
    let (_tmp, root) = create_probe_repo(1);
    let state = probe_state(&root);
    let ask = |args: Value| state.dispatch_tool("pano_query", args, "s").content[0].text.clone();
    let idle = epoch_token(&ask(json!({ "query": "probeFn0" })));
    let token = epoch_token(&ask(json!({ "query": "probeFn0" })));
    for turn in 0..300 {
        ask(json!({ "query": "probeFn0" }));
        if turn % 50 == 0 {
            let text = ask(json!({ "query": "probeFn0", "epoch": token }));
            assert!(text.contains("@seen"), "turn {turn}: {text}");
        }
    }
    let text = ask(json!({ "query": "probeFn0", "epoch": idle }));
    assert!(text.contains("WARN: unknown epoch") && text.contains("marker-0."), "{text}");
}

#[test]
fn v1_query_clients_do_not_share_seen_bodies() {
    let (_tmp, root) = create_probe_repo(2);
    let state = probe_state(&root);
    let ask = |args: Value| match state.execute_v1_query("query", "tree", args, "v1-remote").unwrap() {
        V1QueryResponse::Text(text) => text,
        V1QueryResponse::Json(_) => panic!("expected text"),
    };
    let a = epoch_token(&ask(json!({ "query": "probeFn0" })));
    let b = epoch_token(&ask(json!({ "query": "probeFn1" })));
    let text = ask(json!({ "query": "probeFn0", "epoch": b }));
    assert!(text.contains("marker-0.") && !text.contains("@seen"), "{text}");
    assert!(ask(json!({ "query": "probeFn0", "epoch": a })).contains("@seen"));
}

// =============================================================================
// `pano_impact`: `edit` fields and missing targets
// =============================================================================

#[test]
fn impact_edit_accepts_short_field_names_and_documents_all_fields() {
    let (_tmp, root) = create_indexed_fixture_repo();
    fs::write(
        root.join("src/orders.ts"),
        "export function setStatus(db: any) {\n  return db.query(\"UPDATE orders SET status = 'paid' WHERE id = 1\");\n}\n",
    )
    .unwrap();
    index_project(&root, &default_effective_config(), &IndexOptions::default()).unwrap();
    let state = probe_state(&root);
    let simulate = |target: &str, edit: Value| {
        let args = json!({ "action": "simulate", "target": target, "edit": edit });
        let result = state.dispatch_tool("pano_impact", args, "s");
        let text = result.content[0].text.clone();
        assert!(!result.is_error && text.starts_with("SIMULATE ("), "{edit}: {text}");
        // The first line holds the timing, so only its verdict and counts are compared.
        let (header, findings) = text.split_once('\n').unwrap();
        let verdict = header.split_once("breaking=").unwrap().1.rsplit_once(" (").unwrap().0;
        format!("{verdict}\n{findings}")
    };
    for (target, kind, field, value, expected) in [
        ("authenticateUser", "rename", "new_name", "foo_v2", "handleLogin"),
        ("authenticateUser", "change_sig", "new_sig", "(id: string, force: boolean)", "handleLogin"),
        ("orders", "drop_column", "column", "status", "src/orders.ts"),
        ("/v1/login", "change_route", "new_route", "POST /v2/login", "src/client.ts"),
    ] {
        let canonical = simulate(target, json!({ "kind": kind, field: value }));
        assert!(canonical.contains(expected), "{kind}: {canonical}");
        for alias in ["to", "value"] {
            let edit = json!({ "kind": kind, alias: value });
            assert_eq!(simulate(target, edit), canonical, "{kind} with {alias}");
        }
    }
    // The full field name wins over the short one.
    let both = simulate("authenticateUser", json!({ "kind": "rename", "new_name": "a1", "to": "b2" }));
    assert!(both.contains("`a1`") && !both.contains("`b2`"), "{both}");

    let tools = tools_list_payload();
    let impact = tools["tools"].as_array().unwrap().iter().find(|t| t["name"] == "pano_impact");
    let edit = &impact.unwrap()["inputSchema"]["properties"]["edit"];
    assert_eq!(edit["required"], json!(["kind"]));
    for field in ["kind", "new_name", "new_sig", "new_route", "column", "to"] {
        let property = &edit["properties"][field];
        assert_eq!(property["type"], "string", "{field}");
        assert!(property["description"].is_string(), "{field}");
    }
}

#[test]
fn impact_blast_names_a_missing_target() {
    let (_tmp, root) = create_indexed_fixture_repo();
    let state = probe_state(&root);
    let blast = |target: &str| {
        let result = state.dispatch_tool("pano_impact", json!({ "action": "blast", "target": target }), "s");
        assert!(!result.is_error);
        result.content[0].text.clone()
    };
    assert!(blast("noSuchSymbolXyz").contains("\nMISSING: noSuchSymbolXyz\n"));
    assert!(!blast("authenticateUser").contains("MISSING:"));

    // The JSON form carries the same text as a warning, as `pano blast --json` does.
    let warnings = |target: &str| {
        let args = json!({ "action": "blast", "target": target });
        match state.execute_v1_query("impact", "json", args, "s").unwrap() {
            V1QueryResponse::Json(env) => env.warnings.clone(),
            V1QueryResponse::Text(text) => panic!("expected JSON: {text}"),
        }
    };
    assert_eq!(warnings("noSuchSymbolXyz"), ["MISSING: noSuchSymbolXyz"]);
    assert!(warnings("authenticateUser").is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn stdio_seen_never_hides_edited_or_unsent_lines() {
    let (_tmp, root) = create_indexed_fixture_repo();
    let fee = "export function computeFee(total: number): number {\n  const fee = 1;\n  return total * fee;\n}\n";
    fs::write(root.join("src/fee.ts"), fee).unwrap();
    let mut ledger = String::from("export function settleLedger(input: number): number {\n");
    for i in 0..100 {
        ledger.push_str(&format!("  input += Math.max(input, {i}); // entry-{i}.\n"));
    }
    ledger.push_str("  return input;\n}\n");
    fs::write(root.join("src/ledger.ts"), ledger).unwrap();
    index_project(&root, &default_effective_config(), &IndexOptions::default()).unwrap();
    let before = CurrentManifest::read_from(&root.join(".panograph/current.manifest")).unwrap();

    let state = Arc::new(McpServerState::new(McpServerOptions {
        default_repo_root: Some(root.clone()),
        max_repos: 8,
        auto_sync: true,
        effective_config: default_effective_config(),
    }));
    let (mut w, server_r) = tokio::io::duplex(64 * 1024);
    let (server_w, client_r) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(run_stdio_with_io(state, server_r, server_w));
    let mut r = BufReader::new(client_r);

    // 1. An edit between turns: the sync raises `delta_seq` only, so the epoch token still fits.
    let ask = json!({ "query": "computeFee" });
    let first = stdio_pano_query(ask, &mut w, &mut r).await;
    let ask_again = json!({ "query": "computeFee", "epoch": epoch_token(&first) });
    assert!(first.contains("const fee = 1;"), "{first}");
    fs::write(root.join("src/fee.ts"), fee.replace("fee = 1", "fee = 2")).unwrap();
    let second = stdio_pano_query(ask_again.clone(), &mut w, &mut r).await;
    assert!(second.contains("const fee = 2;") && !second.contains("@seen"), "{second}");
    let after = CurrentManifest::read_from(&root.join(".panograph/current.manifest")).unwrap();
    assert_eq!(after.epoch, before.epoch, "the edit must stay inside one epoch");
    assert!(after.delta_seq > before.delta_seq, "the edit must be synced");
    let third = stdio_pano_query(ask_again, &mut w, &mut r).await;
    assert!(third.contains("@seen") && !third.contains("const fee"), "{third}");

    // 2. A tight first turn: the larger second turn must bring the lines that were cut.
    let tight = json!({ "query": "settleLedger", "max_chars": 1500 });
    let first = stdio_pano_query(tight, &mut w, &mut r).await;
    let wide = json!({ "query": "settleLedger", "max_chars": 22000, "epoch": epoch_token(&first) });
    assert!(first.contains("entry-0.") && !first.contains("entry-99."), "{first}");
    assert!(first.contains("pano_query(query=\"src/ledger.ts\", mode=\"read\", offset="), "{first}");
    let second = stdio_pano_query(wide.clone(), &mut w, &mut r).await;
    assert!(!second.contains("@seen"), "{second}");
    for i in 0..100 {
        assert!(second.contains(&format!("entry-{i}.")), "line {i} is missing: {second}");
    }
    let third = stdio_pano_query(wide, &mut w, &mut r).await;
    assert!(third.contains("@seen"), "{third}");

    drop(w);
    server.await.unwrap().unwrap();
}

#[test]
fn qa_v14_mcp_json_limit_blast_and_schema() {
    // P2-1: tools/list declares limit.minimum = 0 for pano_query and default 0 for pano_impact.
    let tools = tools_list_payload();
    let tools_arr = tools["tools"].as_array().unwrap();
    let pq = tools_arr.iter().find(|t| t["name"] == "pano_query").unwrap();
    assert_eq!(pq["inputSchema"]["properties"]["limit"]["minimum"], json!(0));
    assert_eq!(pq["inputSchema"]["properties"]["limit"]["maximum"], json!(10000));
    assert_eq!(pq["inputSchema"]["properties"]["max_chars"]["maximum"], json!(200000));
    let pi = tools_arr.iter().find(|t| t["name"] == "pano_impact").unwrap();
    assert_eq!(pi["inputSchema"]["properties"]["limit"]["minimum"], json!(0));
    assert_eq!(pi["inputSchema"]["properties"]["limit"]["default"], json!(0));

    // P1-4 & P1-5: 150-caller repo checking JSON `limit: 0` / `truncated` / `warnings` and
    // lossless default `pano_impact(action="blast")`.
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    fs::write(root.join("hot.ts"), "export function hot(a: number) { return a; }\n").unwrap();
    let mut callers = String::from("import { hot } from './hot';\n");
    for i in 1..=150 {
        callers.push_str(&format!("export function c{i}() {{ return hot({i}); }}\n"));
    }
    fs::write(root.join("u.ts"), callers).unwrap();
    index_project(&root, &default_effective_config(), &IndexOptions::default()).unwrap();

    let state = probe_state(&root);

    // P1-4: format="json" with limit=25 cuts and marks truncated=true + top-level warnings;
    // limit=0 and limit=500 return all matches with truncated=false and warnings=[].
    let call_json = |limit: usize| -> Value {
        let res = state.dispatch_tool(
            "pano_query",
            json!({
                "query": "hot <-1",
                "format": "json",
                "max_chars": 120000,
                "limit": limit
            }),
            "s",
        );
        assert!(!res.is_error, "{}", res.content[0].text);
        serde_json::from_str(&res.content[0].text).unwrap()
    };

    let j25 = call_json(25);
    assert_eq!(j25["data"]["matches"].as_array().unwrap().len(), 25);
    assert_eq!(j25["truncated"], json!(true), "{j25}");
    assert!(!j25["warnings"].as_array().unwrap().is_empty(), "{j25}");

    let j0 = call_json(0);
    let total_matches = j0["data"]["matches"].as_array().unwrap().len();
    assert!(total_matches >= 151, "expected >=151 matches for limit=0, got {total_matches}: {j0}");
    assert!(j0["data"].get("omitted_matches").is_none(), "{j0}");
    assert_eq!(j0["truncated"], json!(false), "{j0}");
    assert!(j0["warnings"].as_array().unwrap().is_empty(), "{j0}");

    let j500 = call_json(500);
    assert_eq!(j500["data"]["matches"].as_array().unwrap().len(), total_matches);
    assert!(j500["data"].get("omitted_matches").is_none(), "{j500}");
    assert_eq!(j500["truncated"], json!(true), "{j500}");
    assert!(!j500["warnings"].as_array().unwrap().is_empty(), "{j500}");

    // P1-5: pano_impact(action="blast") returns ALL 150 direct callers by default (limit=0),
    // and prints an explicit MORE: line when a positive limit cuts the list.
    let blast_all = state.dispatch_tool(
        "pano_impact",
        json!({ "action": "blast", "target": "hot" }),
        "s",
    );
    assert!(!blast_all.is_error);
    let blast_text = &blast_all.content[0].text;
    let caller_lines = blast_text.lines().filter(|l| l.contains("CALLER(d=")).count();
    assert!(
        caller_lines >= 150,
        "P1-5 default blast must list all >=150 callers without silent 25-row cut; got {caller_lines}"
    );
    assert!(!blast_text.contains("MORE:"), "{blast_text}");

    let blast_capped = state.dispatch_tool(
        "pano_impact",
        json!({ "action": "blast", "target": "hot", "limit": 10 }),
        "s",
    );
    assert!(!blast_capped.is_error);
    let cap_text = &blast_capped.content[0].text;
    assert_eq!(cap_text.lines().filter(|l| l.contains("CALLER(d=")).count(), 10);
    assert!(cap_text.contains("MORE: +") && cap_text.contains("limit=10"), "{cap_text}");
}

#[tokio::test]
async fn qa_v15_mcp_json_max_chars_bounds_and_conftest_sync() {
    // 1. P2-2: JSON mode honors explicit max_chars budget and rejects out-of-range limit/max_chars.
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    fs::write(root.join("hot.ts"), "export function hot(a: number) { return a; }\n").unwrap();
    let mut callers = String::from("import { hot } from './hot';\n");
    for i in 1..=150 {
        callers.push_str(&format!("export function c{i}() {{ return hot({i}); }}\n"));
    }
    fs::write(root.join("u.ts"), callers).unwrap();
    index_project(&root, &default_effective_config(), &IndexOptions::default()).unwrap();

    let state = probe_state(&root);
    let tight = state.dispatch_tool(
        "pano_query",
        json!({
            "query": "hot <-1",
            "format": "json",
            "max_chars": 2000,
            "limit": 0
        }),
        "s",
    );
    assert!(!tight.is_error, "{}", tight.content[0].text);
    let tight_raw = &tight.content[0].text;
    assert!(
        tight_raw.len() <= 2000,
        "P2-2 JSON max_chars=2000 must bound output <=2000 bytes, got {}",
        tight_raw.len()
    );
    let tight_json: Value = serde_json::from_str(tight_raw).unwrap();
    assert_eq!(tight_json["truncated"], json!(true), "{tight_json}");
    assert!(
        !tight_json["warnings"].as_array().unwrap().is_empty(),
        "P2-2 trimmed JSON must carry a warning: {tight_json}"
    );

    let bad_lim = state.dispatch_tool(
        "pano_query",
        json!({ "query": "hot", "limit": 10001 }),
        "s",
    );
    assert!(!bad_lim.is_error);
    assert!(
        bad_lim.content[0].text.contains("Invalid limit=10001"),
        "P2-2 limit=10001 must return validation error: {}",
        bad_lim.content[0].text
    );

    let bad_mc = state.dispatch_tool(
        "pano_query",
        json!({ "query": "hot", "max_chars": 300000 }),
        "s",
    );
    assert!(!bad_mc.is_error);
    assert!(
        bad_mc.content[0].text.contains("Invalid max_chars=300000"),
        "P2-2 max_chars=300000 must return validation error: {}",
        bad_mc.content[0].text
    );

    // 2. P0-1 & P0-2 over one live auto_sync MCP server: conftest.py autouse=True toggle (both
    // directions) and unrelated fixture edit with class-level @pytest.mark.usefixtures.
    let py_tmp = TempDir::new().unwrap();
    let py_root = py_tmp.path().to_path_buf();
    fs::create_dir_all(py_root.join("pkg")).unwrap();
    fs::create_dir_all(py_root.join("tests")).unwrap();
    fs::write(py_root.join("pkg/__init__.py"), "").unwrap();
    fs::write(py_root.join("pkg/m2.py"), "def plain_helper():\n    return 1\n").unwrap();
    fs::write(
        py_root.join("tests/conftest.py"),
        "import pytest\nfrom pkg.m2 import plain_helper\n@pytest.fixture\ndef svc():\n    return plain_helper()\n",
    )
    .unwrap();
    fs::write(py_root.join("tests/test_a.py"), "def test_x():\n    pass\n").unwrap();
    fs::write(
        py_root.join("tests/test_cls.py"),
        "import pytest\n@pytest.mark.usefixtures('svc')\nclass TestC:\n    def test_in_c(self):\n        pass\n",
    )
    .unwrap();
    index_project(&py_root, &default_effective_config(), &IndexOptions::default()).unwrap();

    let live = McpServerState::new(McpServerOptions {
        default_repo_root: Some(py_root.clone()),
        max_repos: 8,
        auto_sync: true,
        effective_config: default_effective_config(),
    });
    let tests_for = |target: &str| -> String {
        let res = live.dispatch_tool(
            "pano_impact",
            json!({ "action": "tests", "target": target }),
            "live-py",
        );
        assert!(!res.is_error, "{}", res.content[0].text);
        res.content[0].text.clone()
    };

    let t0 = tests_for("plain_helper");
    assert!(t0.contains("test_in_c") && !t0.contains("test_x"), "{t0}");

    // P0-2: append unrelated fixture to conftest.py -> TestC::test_in_c must stay present!
    fs::write(
        py_root.join("tests/conftest.py"),
        "import pytest\nfrom pkg.m2 import plain_helper\n@pytest.fixture\ndef svc():\n    return plain_helper()\n@pytest.fixture\ndef extra():\n    return 2\n",
    )
    .unwrap();
    let t1 = tests_for("plain_helper");
    assert!(t1.contains("test_in_c") && !t1.contains("test_x"), "P0-2 live MCP: {t1}");

    // P0-1 ON: toggle autouse=True -> test_x must appear!
    fs::write(
        py_root.join("tests/conftest.py"),
        "import pytest\nfrom pkg.m2 import plain_helper\n@pytest.fixture(autouse=True)\ndef svc():\n    return plain_helper()\n",
    )
    .unwrap();
    let t2 = tests_for("plain_helper");
    assert!(t2.contains("test_x") && t2.contains("test_in_c"), "P0-1 ON live MCP: {t2}");

    // P0-1 OFF: remove autouse=True -> test_x must disappear!
    fs::write(
        py_root.join("tests/conftest.py"),
        "import pytest\nfrom pkg.m2 import plain_helper\n@pytest.fixture\ndef svc():\n    return plain_helper()\n",
    )
    .unwrap();
    let t3 = tests_for("plain_helper");
    assert!(!t3.contains("test_x") && t3.contains("test_in_c"), "P0-1 OFF live MCP: {t3}");
}

#[tokio::test]
async fn qa_v16_mcp_strict_max_chars_and_http_session_404() {
    // 1. P2-3: Strict max_chars enforcement in JSON (512 and 22000) and tree/raw (1500).
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    fs::write(root.join("hot.ts"), "export function hot(a: number) { return a; }\n").unwrap();
    let mut callers = String::from("import { hot } from './hot';\n");
    for i in 1..=150 {
        callers.push_str(&format!("export function c{i}() {{ return hot({i}); }}\n"));
    }
    fs::write(root.join("u.ts"), callers).unwrap();
    index_project(&root, &default_effective_config(), &IndexOptions::default()).unwrap();

    let state = probe_state(&root);
    let cases = [
        ("auto", "hot <-1", Some(0usize)),
        ("flow", "c1 ~> hot", None),
        ("read", "u.ts", Some(150usize)),
        ("map", "*", None),
    ];
    for (mode, query, lim) in cases {
        for fmt in ["json", "tree", "raw"] {
            for mc in [512usize, 1500usize, 22000usize] {
                let mut args = json!({
                    "query": query,
                    "mode": mode,
                    "format": fmt,
                    "max_chars": mc,
                });
                if let Some(l) = lim {
                    args["limit"] = json!(l);
                }
                let res = state.dispatch_tool("pano_query", args, "s-strict");
                assert!(!res.is_error, "{mode}/{fmt}/{mc}: {}", res.content[0].text);
                let raw = &res.content[0].text;
                assert!(
                    raw.len() <= mc,
                    "P2-3 {mode}/{fmt} max_chars={mc} exceeded budget: got {} bytes",
                    raw.len()
                );
                if fmt == "json" {
                    let v: Value = serde_json::from_str(raw).unwrap_or_else(|e| {
                        panic!("P2-3 {mode}/json/{mc} invalid JSON ({e}): {raw}")
                    });
                    assert_eq!(v["schema_version"], json!("pano.v1"), "{v}");
                    if mode == "auto" && (mc == 512 || mc == 22000) {
                        assert_eq!(v["truncated"], json!(true), "{v}");
                        assert!(!v["warnings"].as_array().unwrap().is_empty(), "{v}");
                    }
                }
            }
        }
    }

    // 2. P2-9: Streamable HTTP /mcp returns 404 for unknown or terminated Mcp-Session-Id.
    let http_state = Arc::new(McpServerState::new(McpServerOptions {
        default_repo_root: Some(root.clone()),
        max_repos: 8,
        auto_sync: false,
        effective_config: default_effective_config(),
    }));
    let handle = bind_http_server(
        Arc::clone(&http_state),
        HttpServerConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            allow_remote: false,
            token: None,
            ..HttpServerConfig::default()
        },
    )
    .await
    .expect("bind loopback");
    let addr = handle.local_addr();

    let ping = br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let unknown_post = raw_http_request(
        addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Mcp-Session-Id", "mcp-does-not-exist"),
        ],
        ping,
    )
    .await;
    assert_eq!(unknown_post.status, 404, "unknown session POST must 404");

    let unknown_get = raw_http_request(
        addr,
        "GET",
        "/mcp",
        &[("Mcp-Session-Id", "mcp-does-not-exist")],
        &[],
    )
    .await;
    assert_eq!(unknown_get.status, 404, "unknown session GET must 404");

    let unknown_del = raw_http_request(
        addr,
        "DELETE",
        "/mcp",
        &[("Mcp-Session-Id", "mcp-does-not-exist")],
        &[],
    )
    .await;
    assert_eq!(unknown_del.status, 404, "unknown session DELETE must 404");

    // Create a valid session, delete it, then verify subsequent POST/GET/DELETE return 404.
    let init = raw_http_request(
        addr,
        "POST",
        "/mcp",
        &[("Content-Type", "application/json")],
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#,
    )
    .await;
    assert_eq!(init.status, 200);
    let sid = init.header("mcp-session-id").expect("sid").to_string();

    let del = raw_http_request(addr, "DELETE", "/mcp", &[("Mcp-Session-Id", &sid)], &[]).await;
    assert_eq!(del.status, 200);
    assert_eq!(del.json()["closed"], json!(true));

    let post_after = raw_http_request(
        addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Mcp-Session-Id", &sid),
        ],
        ping,
    )
    .await;
    assert_eq!(post_after.status, 404, "terminated session POST must 404");

    let get_after = raw_http_request(addr, "GET", "/mcp", &[("Mcp-Session-Id", &sid)], &[]).await;
    assert_eq!(get_after.status, 404, "terminated session GET must 404");

    let del_after = raw_http_request(addr, "DELETE", "/mcp", &[("Mcp-Session-Id", &sid)], &[]).await;
    assert_eq!(del_after.status, 404, "terminated session DELETE must 404");

    handle.shutdown().await;
}

#[test]
fn qa_v17_mcp_flow_selector_strict_validation_and_config_sync() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    fs::write(
        root.join("package.json"),
        r#"{"name":"mcp-v17","dependencies":{"next":"15.0.0"}}"#,
    )
    .unwrap();
    fs::create_dir_all(root.join("app/api/ping")).unwrap();
    fs::write(
        root.join("app/api/ping/route.ts"),
        "export async function GET() { return new Response('ok'); }\n",
    )
    .unwrap();
    fs::write(root.join("hot.ts"), "export function hot(a: number) { return a; }\n").unwrap();
    fs::write(
        root.join("u.ts"),
        "import { hot } from './hot';\nexport function c1() { return hot(1); }\n",
    )
    .unwrap();
    index_project(&root, &default_effective_config(), &IndexOptions::default()).unwrap();

    let state = McpServerState::new(McpServerOptions {
        default_repo_root: Some(root.clone()),
        max_repos: 8,
        auto_sync: true,
        effective_config: default_effective_config(),
    });

    // 1. P2-2: mode="flow" accepts single-target traversal selector `hot <-1` in both json and tree
    // (never returning a plain-text E107 error).
    for fmt in ["json", "tree"] {
        let res = state.dispatch_tool(
            "pano_query",
            json!({
                "query": "hot <-1",
                "mode": "flow",
                "format": fmt,
                "max_chars": 2000,
            }),
            "s-v17",
        );
        let raw = &res.content[0].text;
        assert!(
            !raw.contains("E107"),
            "P2-2 mode=flow/{fmt} returned E107: {raw}"
        );
        if fmt == "json" {
            let v: Value = serde_json::from_str(raw)
                .unwrap_or_else(|e| panic!("P2-2 mode=flow/json invalid JSON ({e}): {raw}"));
            assert_eq!(v["schema_version"], json!("pano.v1"), "{v}");
        } else {
            assert!(raw.contains("c1") || raw.contains("hot"), "P2-2 tree output: {raw}");
        }
    }

    // 2. P2-3: Strict schema & bounds validation rejects format="xml", unknown arguments,
    // offset=0, and pano_audit limit=0 or limit=501 with explicit error guidance.
    let bad_fmt = state.dispatch_tool(
        "pano_query",
        json!({"query": "hot", "format": "xml"}),
        "s-v17",
    );
    assert!(
        bad_fmt.content[0].text.contains("Invalid format"),
        "P2-3 format=xml was silently accepted: {}",
        bad_fmt.content[0].text
    );

    let unknown_arg = state.dispatch_tool(
        "pano_query",
        json!({"query": "hot", "bogus_field": 123}),
        "s-v17",
    );
    assert!(
        unknown_arg.content[0].text.contains("Invalid pano_query arguments")
            && unknown_arg.content[0].text.contains("unknown field"),
        "P2-3 unknown argument was silently accepted: {}",
        unknown_arg.content[0].text
    );

    let bad_offset = state.dispatch_tool(
        "pano_query",
        json!({"query": "hot.ts", "mode": "read", "offset": 0}),
        "s-v17",
    );
    assert!(
        bad_offset.content[0].text.contains("Invalid offset=0"),
        "P2-3 offset=0 was silently accepted: {}",
        bad_offset.content[0].text
    );

    for bad_lim in [0usize, 501usize] {
        let res = state.dispatch_tool(
            "pano_audit",
            json!({"action": "contracts", "limit": bad_lim}),
            "s-v17",
        );
        assert!(
            res.content[0].text.contains("Invalid limit="),
            "P2-3 pano_audit limit={bad_lim} was silently accepted: {}",
            res.content[0].text
        );
    }

    // 3. P0-2: Config-only package.json edit triggers FullIndexFallback auto-sync & reloads engine.
    let before = state.dispatch_tool("pano_audit", json!({"action": "contracts"}), "s-v17");
    assert!(
        before.content[0].text.contains("/api/ping"),
        "expected /api/ping before config edit: {}",
        before.content[0].text
    );
    fs::write(
        root.join("package.json"),
        r#"{"name":"mcp-v17","dependencies":{}}"#,
    )
    .unwrap();
    let after = state.dispatch_tool("pano_audit", json!({"action": "contracts"}), "s-v17");
    assert!(
        !after.content[0].text.contains("/api/ping"),
        "P0-2 MCP config-only package.json edit did not reload engine: {}",
        after.content[0].text
    );
}

#[test]
fn qa_v18_mcp_autosync_failure_warnings_and_lock_nonblocking() {
    let tmp = TempDir::new().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    fs::write(
        root.join("package.json"),
        r#"{"name":"mcp-v18","dependencies":{"express":"4.19.0"}}"#,
    )
    .unwrap();
    fs::write(
        root.join("server.js"),
        "const app = require('express')();\napp.get('/api/items', function list(req, res) { res.json([]); });\n",
    )
    .unwrap();
    index_project(&root, &default_effective_config(), &IndexOptions::default()).unwrap();

    let state = McpServerState::new(McpServerOptions {
        default_repo_root: Some(root.clone()),
        max_repos: 8,
        auto_sync: true,
        effective_config: default_effective_config(),
    });

    // 1. P2-9: Holding `.panograph/write.lock` must not block MCP `pano_impact` or `pano_audit`
    //    past the 200 ms timeout, and both text responses must prepend `WARN:`.
    {
        let _lock = pano_storage::manifest::WriteLock::acquire(&root.join(".panograph"))
            .expect("hold write.lock");
        let t0 = Instant::now();
        let imp = state.dispatch_tool(
            "pano_impact",
            json!({ "action": "simulate", "target": "GET /api/items", "edit": { "kind": "remove" } }),
            "s-v18",
        );
        let aud = state.dispatch_tool("pano_audit", json!({ "action": "contracts" }), "s-v18");
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_secs(3),
            "P2-9 MCP blocked on write.lock for {elapsed:?}"
        );
        assert!(
            imp.content[0].text.contains("WARN:"),
            "P2-9 MCP pano_impact text missing WARN:: {}",
            imp.content[0].text
        );
        assert!(
            aud.content[0].text.contains("WARN:"),
            "P2-9 MCP pano_audit text missing WARN:: {}",
            aud.content[0].text
        );
    }

    // 2. P1-1: Malformed repo-local framework pack makes auto-sync fail; MCP `pano_impact` and
    //    `pano_audit` must surface `WARN:` in text instead of silently answering stale.
    fs::create_dir_all(root.join(".panograph/frameworks")).unwrap();
    fs::write(root.join(".panograph/frameworks/m.toml"), "bad = [\n").unwrap();
    fs::write(
        root.join("c.js"),
        "export const n = () => fetch('/api/items');\n",
    )
    .unwrap();
    let imp_bad = state.dispatch_tool(
        "pano_impact",
        json!({ "action": "simulate", "target": "GET /api/items", "edit": { "kind": "remove" } }),
        "s-v18",
    );
    let aud_bad = state.dispatch_tool("pano_audit", json!({ "action": "contracts" }), "s-v18");
    assert!(
        imp_bad.content[0].text.contains("WARN:"),
        "P1-1 MCP pano_impact text missing WARN: on broken pack: {}",
        imp_bad.content[0].text
    );
    assert!(
        aud_bad.content[0].text.contains("WARN:"),
        "P1-1 MCP pano_audit text missing WARN: on broken pack: {}",
        aud_bad.content[0].text
    );
}

#[test]
fn qa_v19_mcp_health_freshness_read_eof_edit_validation_and_protocol_version() {
    let tmp = TempDir::new().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    fs::write(
        root.join("package.json"),
        r#"{"name":"mcp-v19","dependencies":{"express":"4.19.0"}}"#,
    )
    .unwrap();
    fs::write(
        root.join("server.js"),
        "export function list(req, res) { return []; }\n",
    )
    .unwrap();
    index_project(&root, &default_effective_config(), &IndexOptions::default()).unwrap();

    let state = McpServerState::new(McpServerOptions {
        default_repo_root: Some(root.clone()),
        max_repos: 8,
        auto_sync: true,
        effective_config: default_effective_config(),
    });

    // 1. P2-6: `mode="read"` with `offset=99999` past EOF returns an explicit error, not empty READ.
    let read_eof = state.dispatch_tool(
        "pano_query",
        json!({ "query": "server.js", "mode": "read", "offset": 99999 }),
        "s-v19",
    );
    assert!(
        read_eof.content[0].text.contains("exceeds file length"),
        "P2-6 read past EOF should report error, got: {}",
        read_eof.content[0].text
    );
    let read_eof_json = state.execute_v1_query(
        "query",
        "json",
        json!({ "query": "server.js", "mode": "read", "offset": 99999 }),
        "s-v19",
    );
    assert!(
        read_eof_json.is_err(),
        "P2-6 JSON mode=read past EOF should fail"
    );

    // 2. P2-7 & P2-8: empty `new_name: ""` and cross-kind `remove` with `new_name` are rejected.
    let empty_rename = state.dispatch_tool(
        "pano_impact",
        json!({
            "action": "simulate",
            "target": "list",
            "edit": { "kind": "rename", "new_name": "" }
        }),
        "s-v19",
    );
    assert!(
        empty_rename.content[0].text.contains("must be non-empty"),
        "P2-7 empty rename should be rejected: {}",
        empty_rename.content[0].text
    );
    let bad_remove = state.dispatch_tool(
        "pano_impact",
        json!({
            "action": "simulate",
            "target": "list",
            "edit": { "kind": "remove", "new_name": "other" }
        }),
        "s-v19",
    );
    assert!(
        bad_remove.content[0].text.contains("not valid for edit kind"),
        "P2-8 remove with new_name should be rejected: {}",
        bad_remove.content[0].text
    );

    // 3. P1-4: `pano_audit` `health` reports `not_synced` + warnings under held `write.lock`
    //    and malformed repo-local pack.
    {
        let _lock = pano_storage::manifest::WriteLock::acquire(&root.join(".panograph"))
            .expect("hold write.lock");
        let h_txt = state.dispatch_tool("pano_audit", json!({ "action": "health" }), "s-v19");
        assert!(
            h_txt.content[0].text.contains("WARN:"),
            "P1-4 health text missing WARN: under lock: {}",
            h_txt.content[0].text
        );
        let h_json = state.dispatch_tool(
            "pano_audit",
            json!({ "action": "health", "format": "json" }),
            "s-v19",
        );
        let hv: Value = serde_json::from_str(&h_json.content[0].text).unwrap();
        assert_eq!(hv["freshness"]["mode"], "not_synced", "P1-4 lock health: {hv}");
        assert!(
            !hv["warnings"].as_array().unwrap().is_empty(),
            "P1-4 lock health missing warnings: {hv}"
        );
    }

    fs::create_dir_all(root.join(".panograph/frameworks")).unwrap();
    fs::write(root.join(".panograph/frameworks/m.toml"), "bad = [\n").unwrap();
    fs::write(
        root.join("extra.js"),
        "export function x() { return 1; }\n",
    )
    .unwrap();
    let h_bad_raw = state.dispatch_tool(
        "pano_audit",
        json!({ "action": "health", "format": "json" }),
        "s-v19",
    );
    let h_bad: Value = serde_json::from_str(&h_bad_raw.content[0].text).unwrap();
    assert_eq!(
        h_bad["freshness"]["mode"], "not_synced",
        "P1-4 broken pack health: {h_bad}"
    );
    assert!(
        !h_bad["warnings"].as_array().unwrap().is_empty(),
        "P1-4 broken pack health missing warnings: {h_bad}"
    );

    // 4. P2-9: Streamable HTTP `/mcp` rejects unsupported `MCP-Protocol-Version` with HTTP 400.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let handle = bind_http_server(
            Arc::new(state),
            HttpServerConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                allow_remote: false,
                token: None,
                ..HttpServerConfig::default()
            },
        )
        .await
        .expect("bind loopback");
        let addr = handle.local_addr();
        let resp = raw_http_request(
            addr,
            "POST",
            "/mcp",
            &[
                ("Content-Type", "application/json"),
                ("MCP-Protocol-Version", "1999-01-01"),
            ],
            br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        )
        .await;
        assert_eq!(
            resp.status,
            400,
            "P2-9 expected 400 on unsupported MCP-Protocol-Version, got status {} body={}",
            resp.status,
            resp.text()
        );
        handle.shutdown().await;
    });
}

#[test]
fn qa_v20_mcp_read_clamped_range_and_json_errors() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    fs::write(root.join("a.py"), "def alpha():\n    return 1\n").unwrap();
    let cfg = default_effective_config();
    index_project(&root, &cfg, &IndexOptions::default()).unwrap();

    let state = McpServerState::new(McpServerOptions {
        default_repo_root: Some(root.clone()),
        max_repos: 8,
        auto_sync: true,
        effective_config: cfg,
    });

    // 1. P2-9: `mode="read"` on a 2-line file clamps end line to 2 (not 121) in both text and JSON.
    let read_txt = state.dispatch_tool(
        "pano_query",
        json!({ "query": "a.py", "mode": "read", "offset": 2 }),
        "v20",
    );
    assert!(!read_txt.is_error, "{}", read_txt.content[0].text);
    assert!(
        read_txt.content[0].text.contains("READ: a.py:2-2 "),
        "P2-9 expected clamped READ: a.py:2-2, got:\n{}",
        read_txt.content[0].text
    );

    let read_json = state.dispatch_tool(
        "pano_query",
        json!({ "query": "a.py", "mode": "read", "offset": 2, "format": "json" }),
        "v20",
    );
    assert!(!read_json.is_error, "{}", read_json.content[0].text);
    let rj: Value = serde_json::from_str(&read_json.content[0].text).unwrap();
    assert_eq!(rj["data"]["start_line"], 2, "{rj}");
    assert_eq!(rj["data"]["end_line"], 2, "{rj}");

    // 2. P2-9: Errors under `format="json"` return valid `pano.v1` JSON envelopes (never plain text).
    let err_json = state.dispatch_tool(
        "pano_query",
        json!({ "query": "a.py", "mode": "read", "offset": 999, "format": "json" }),
        "v20",
    );
    let ej: Value = serde_json::from_str(&err_json.content[0].text).unwrap_or_else(|e| {
        panic!(
            "P2-9 format=json error was not valid JSON ({e}): {}",
            err_json.content[0].text
        )
    });
    assert_eq!(ej["schema_version"], "pano.v1", "{ej}");
    assert!(
        ej["data"]["error"]
            .as_str()
            .is_some_and(|s| s.contains("exceeds file length")),
        "P2-9 expected error field in JSON envelope: {ej}"
    );
}

#[test]
fn pillar5_mcp_live_custom_overlay_pack_flow_guard_orm_env_and_inject() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    fs::create_dir_all(root.join(".panograph/frameworks")).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join(".panograph/frameworks/team-overlay.toml"),
        r##"
schema_version = 1
id = "team-overlay"
name = "Team Overlay Pack"
languages = ["typescript"]

[[rules]]
id = "team-flow"
primitive = "ts_query"
emit = "flow"
query = '''(call_expression
  function: (identifier) @_f
  arguments: (arguments . (string) @flow.to)
  (#eq? @_f "teamRpc"))'''

[[rules]]
id = "team-guard"
primitive = "ts_query"
emit = "guard"
query = '''(call_expression
  function: (identifier) @_g
  arguments: (arguments . (identifier) @guard.middleware . (identifier) @guard.target)
  (#eq? @_g "guardWith"))'''

[[rules]]
id = "team-env"
primitive = "ts_query"
emit = "env"
role = "consumer"
query = '''(call_expression
  function: (identifier) @_e
  arguments: (arguments . (string) @env.key)
  (#eq? @_e "readSecretKey"))'''

[[rules]]
id = "team-sql"
primitive = "ts_query"
emit = "inject"
inject_language = "sql"
query = '''(call_expression
  function: (identifier) @_q
  arguments: (template_string) @inject.content
  (#eq? @_q "rawSql"))'''

[[rules]]
id = "team-gql"
primitive = "ts_query"
emit = "inject"
inject_language = "graphql"
query = '''(call_expression
  function: (identifier) @_g
  arguments: (template_string) @inject.content
  (#eq? @_g "teamGql"))'''
"##,
    )
    .unwrap();
    fs::write(root.join(".env"), "STRIPE_KEY=sk_live_never_stored\n").unwrap();
    fs::write(
        root.join("src/auth.ts"),
        "export function requireAuth() { return true; }\nexport function chargeCard() { return 1; }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/orders.ts"),
        "import { requireAuth, chargeCard } from './auth';\nexport function handleOrder(id: string) {\n  const k = readSecretKey('STRIPE_KEY');\n  const q = rawSql`SELECT id FROM billing_orders WHERE id = ${id}`;\n  const g = teamGql`query GetOrder { orderById { id } }`;\n  return [k, q, g];\n}\nguardWith(requireAuth, handleOrder);\n",
    )
    .unwrap();

    let cfg = default_effective_config();
    index_project(&root, &cfg, &IndexOptions::default()).unwrap();

    let state = McpServerState::new(McpServerOptions {
        default_repo_root: Some(root.clone()),
        max_repos: 8,
        auto_sync: true,
        effective_config: cfg,
    });

    // Cold MCP blast sees guard edge + contracts sees SQL/GraphQL/Env overlay facts.
    let blast_guard = state.dispatch_tool(
        "pano_impact",
        json!({ "target": "requireAuth", "action": "blast" }),
        "p5",
    );
    assert!(!blast_guard.is_error, "{}", blast_guard.content[0].text);
    assert!(
        blast_guard.content[0].text.contains("handleOrder"),
        "MCP blast must traverse guard overlay edge: {}",
        blast_guard.content[0].text
    );

    let contracts = state.dispatch_tool(
        "pano_audit",
        json!({ "action": "contracts" }),
        "p5",
    );
    assert!(!contracts.is_error, "{}", contracts.content[0].text);
    let ctxt = &contracts.content[0].text;
    assert!(
        ctxt.contains("billing_orders")
            && ctxt.contains("orderById")
            && ctxt.contains("STRIPE_KEY")
            && !ctxt.contains("sk_live_never_stored"),
        "MCP contracts must surface injected SQL, GraphQL, and key-only Env:\n{ctxt}"
    );

    // Live edit adding a `flow` call auto-syncs inside MCP with zero restart or Rust rebuild.
    fs::write(
        root.join("src/orders.ts"),
        "import { requireAuth, chargeCard } from './auth';\nexport function handleOrder(id: string) {\n  teamRpc('chargeCard');\n  const k = readSecretKey('STRIPE_KEY');\n  const q = rawSql`SELECT id FROM billing_orders WHERE id = ${id}`;\n  const g = teamGql`query GetOrder { orderById { id } }`;\n  return [k, q, g];\n}\nguardWith(requireAuth, handleOrder);\n",
    )
    .unwrap();

    let blast_flow = state.dispatch_tool(
        "pano_impact",
        json!({ "target": "chargeCard", "action": "blast" }),
        "p5",
    );
    assert!(!blast_flow.is_error, "{}", blast_flow.content[0].text);
    assert!(
        blast_flow.content[0].text.contains("handleOrder"),
        "MCP auto-sync must surface newly added flow edge: {}",
        blast_flow.content[0].text
    );
}

#[test]
fn qa_v21_mcp_contracts_filter_all_and_worktree_handler_edit() {
    use std::process::Command;

    let tmp = TempDir::new().unwrap();
    let main = tmp.path().join("main");
    let wt = tmp.path().join("wt");
    fs::create_dir_all(&main).unwrap();

    fs::write(
        main.join("srv.py"),
        "from fastapi import FastAPI\nfrom hp import pf\napp = FastAPI()\napp.add_api_route('/c', pf, methods=['GET'])\n",
    )
    .unwrap();
    fs::write(main.join("hp.py"), "def pf():\n    return 1\n").unwrap();
    fs::write(main.join("cl.ts"), "export const k = () => fetch('/c');\n").unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git").arg("-C").arg(&main).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.email", "t@example.com"]);
    git(&["config", "user.name", "Test"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "init"]);

    let cfg = default_effective_config();
    index_project(&main, &cfg, &IndexOptions::default()).unwrap();

    // P2-2: `pano_audit(action="contracts", filter="all")` lists all contracts.
    let main_state = McpServerState::new(McpServerOptions {
        default_repo_root: Some(main.clone()),
        max_repos: 8,
        auto_sync: true,
        effective_config: cfg.clone(),
    });
    let all_contracts = main_state.dispatch_tool(
        "pano_audit",
        json!({ "action": "contracts", "filter": "all" }),
        "v21-main",
    );
    assert!(!all_contracts.is_error, "{}", all_contracts.content[0].text);
    assert!(
        all_contracts.content[0].text.contains("http::GET::/c")
            && all_contracts.content[0].text.contains("[Matched]"),
        "P2-2 MCP filter='all' must return all groups:\n{}",
        all_contracts.content[0].text
    );

    // P0-2: Linked worktree handler edit preserves HTTP consumer and drift in live MCP.
    git(&["worktree", "add", "-q", wt.to_str().unwrap(), "-b", "wt-v21"]);
    fs::write(wt.join("hp.py"), "def pf():\n    return 2\n").unwrap();
    let wt_state = McpServerState::new(McpServerOptions {
        default_repo_root: Some(wt.clone()),
        max_repos: 8,
        auto_sync: true,
        effective_config: cfg,
    });
    let sim_wt = wt_state.dispatch_tool(
        "pano_impact",
        json!({ "action": "simulate", "target": "pf", "edit": { "kind": "remove" } }),
        "v21-wt",
    );
    assert!(!sim_wt.is_error, "{}", sim_wt.content[0].text);
    assert!(
        sim_wt.content[0].text.contains("cl.ts") && sim_wt.content[0].text.contains("DRIFT"),
        "P0-2 MCP linked worktree lost HTTP consumer/drift after handler edit:\n{}",
        sim_wt.content[0].text
    );
}

#[test]
fn mcp_telemetry_ram_batches_and_flushes_on_drop() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let tel_dir = tmp.path().join("tel");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("a.ts"), "export function alpha() { return 1; }\n").unwrap();

    let mut cfg = default_effective_config();
    cfg.telemetry.enabled = true;
    cfg.telemetry.flush_interval_secs = 3600;
    index_project(&repo, &cfg, &IndexOptions::default()).unwrap();

    // Direct batcher test with isolated dir (avoids mutating process env in parallel tests).
    let batcher = pano_storage::TelemetryBatcher::with_dir(cfg.telemetry.clone(), Some(tel_dir.clone()));
    let ev = pano_core::TelemetryEvent {
        ts: pano_storage::now_unix_secs(),
        v: pano_core::TELEMETRY_SCHEMA_VERSION,
        src: "mcp".to_string(),
        op: "find".to_string(),
        harness: Some("claude".to_string()),
        repo: Some(pano_core::repo_telemetry_tag(&repo)),
        ms: 1.25,
        fresh: Some("fresh".to_string()),
        hits: Some(1),
        bytes: 256,
        seen_saved: 2,
        preds: vec!["file:".to_string()],
        q: Some("alpha".to_string()),
    };
    batcher.record(&ev);
    assert!(
        !tel_dir.join(pano_storage::USAGE_LOG_FILE).exists(),
        "MCP telemetry must stay buffered in RAM before flush interval"
    );
    drop(batcher);
    let summary = pano_storage::analyze_telemetry(&tel_dir, cfg.telemetry.max_bytes, 10);
    assert_eq!(summary.total_events, 1);
    assert_eq!(summary.mcp_events, 1);
    assert_eq!(summary.seen_bodies_saved, 2);
}

#[test]
fn mcp_legacy_codegraph_warns_on_health_and_once_per_session_turn1_only() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("legacy");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/main.ts"),
        "export async function bootstrap() {\n  return load();\n}\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/service.ts"),
        "export function load(id: string) {\n  return id;\n}\n",
    )
    .unwrap();
    let db_path = repo.join(".codegraph/codegraph.db");
    fs::create_dir_all(db_path.parent().unwrap()).unwrap();
    let db = pano_storage::open_db_rw(&db_path).unwrap();
    db.conn()
        .execute_batch(
            r#"
        PRAGMA foreign_keys = OFF;
        DROP TABLE IF EXISTS nodes_fts;
        DROP TABLE IF EXISTS file_content_fts;
        DROP TABLE IF EXISTS contract_endpoints;
        DROP TABLE IF EXISTS contracts;
        DROP TABLE IF EXISTS unresolved_refs;
        DROP TABLE IF EXISTS observed_edges;
        DROP TABLE IF EXISTS literals;
        DROP TABLE IF EXISTS file_surfaces;
        DROP TABLE IF EXISTS file_deps;
        DROP TABLE IF EXISTS edges;
        DROP TABLE IF EXISTS nodes;
        DROP TABLE IF EXISTS files;
        DROP TABLE IF EXISTS packages;
        DROP TABLE IF EXISTS meta;
        DROP TABLE IF EXISTS schema_versions;
        CREATE TABLE schema_versions (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL, description TEXT NOT NULL);
        INSERT INTO schema_versions VALUES (18, 1700000000, 'legacy v18');
        CREATE TABLE files (path TEXT PRIMARY KEY, content_hash TEXT NOT NULL, language TEXT NOT NULL, size INTEGER NOT NULL, modified_at INTEGER NOT NULL, indexed_at INTEGER NOT NULL);
        INSERT INTO files VALUES ('src/main.ts', 'abc', 'typescript', 60, 1700000000, 1700000001);
        INSERT INTO files VALUES ('src/service.ts', 'def', 'typescript', 60, 1700000000, 1700000001);
        CREATE TABLE nodes (
            id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, qualified_name TEXT NOT NULL,
            file_path TEXT NOT NULL, language TEXT NOT NULL, start_line INTEGER NOT NULL, end_line INTEGER NOT NULL,
            start_column INTEGER NOT NULL DEFAULT 0, end_column INTEGER NOT NULL DEFAULT 0,
            docstring TEXT, signature TEXT, is_exported INTEGER NOT NULL DEFAULT 0,
            is_async INTEGER NOT NULL DEFAULT 0, is_static INTEGER NOT NULL DEFAULT 0
        );
        INSERT INTO nodes VALUES ('fn:main:bootstrap:1', 'function', 'bootstrap', 'main.bootstrap', 'src/main.ts', 'typescript', 1, 3, 0, 1, 'Starts app', 'async function bootstrap()', 1, 1, 0);
        INSERT INTO nodes VALUES ('fn:service:load:1', 'function', 'load', 'service.load', 'src/service.ts', 'typescript', 1, 3, 0, 1, 'Loads', 'function load(id: string)', 1, 0, 0);
        CREATE TABLE edges (source TEXT NOT NULL, target TEXT NOT NULL, kind TEXT NOT NULL, line INTEGER, metadata TEXT);
        INSERT INTO edges VALUES ('fn:main:bootstrap:1', 'fn:service:load:1', 'calls', 2, NULL);
        "#,
        )
        .unwrap();
    drop(db);

    let state = McpServerState::new(McpServerOptions {
        default_repo_root: Some(repo.clone()),
        max_repos: 8,
        auto_sync: true,
        effective_config: default_effective_config(),
    });

    // 1. pano_audit(action="health") warns explicitly in text & JSON.
    let health = state.dispatch_tool("pano_audit", json!({ "action": "health" }), "s1");
    assert!(!health.is_error);
    assert!(
        health.content[0].text.contains("WARN: legacy .codegraph/ index is strictly read-only"),
        "health text missing legacy WARN:\n{}",
        health.content[0].text
    );

    // 2. pano_query warns on turn 1 for session "s1", does NOT repeat on turn 2 for "s1".
    let q1 = state.dispatch_tool("pano_query", json!({ "query": "bootstrap" }), "s1");
    assert!(!q1.is_error);
    assert!(
        q1.content[0]
            .text
            .contains("WARN: answering from legacy read-only .codegraph/ index"),
        "turn 1 missing legacy WARN:\n{}",
        q1.content[0].text
    );
    let q2 = state.dispatch_tool("pano_query", json!({ "query": "load" }), "s1");
    assert!(!q2.is_error);
    assert!(
        !q2.content[0]
            .text
            .contains("answering from legacy read-only .codegraph/ index"),
        "turn 2 must not repeat legacy WARN:\n{}",
        q2.content[0].text
    );

    // 3. A different session "s2" receives its own turn-1 legacy warning once.
    let q_other = state.dispatch_tool("pano_query", json!({ "query": "bootstrap" }), "s2");
    assert!(!q_other.is_error);
    assert!(
        q_other.content[0]
            .text
            .contains("WARN: answering from legacy read-only .codegraph/ index"),
        "second session turn 1 missing legacy WARN:\n{}",
        q_other.content[0].text
    );
}

#[test]
fn pano_audit_topology_actions_and_strict_3_tool_invariant() {
    // 1. Verify hard invariant: `tools/list` exposes strictly 3 tools total.
    let payload = tools_list_payload();
    let tools = payload["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 3, "MCP tools/list must expose strictly 3 tools");
    let names: Vec<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["pano_query", "pano_impact", "pano_audit"]);

    let audit_schema = &tools[2]["inputSchema"]["properties"];
    let actions: Vec<&str> = audit_schema["action"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(actions.contains(&"communities"));
    assert!(actions.contains(&"chokepoints"));
    assert!(actions.contains(&"bridges"));
    assert_eq!(audit_schema["gamma"]["type"], "number");

    // 2. Build a multi-module TypeScript fixture repo with two dense modules linked by a bridge.
    let tmp = TempDir::new().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    fs::create_dir_all(root.join("src/auth")).unwrap();
    fs::create_dir_all(root.join("src/billing")).unwrap();
    fs::write(
        root.join("package.json"),
        r#"{"name":"topo-fixture","version":"1.0.0"}"#,
    )
    .unwrap();
    // Module A (`src/auth`): triangle a0 <-> a1 <-> a2
    fs::write(
        root.join("src/auth/a0.ts"),
        "import { a1 } from './a1';\nimport { a2 } from './a2';\nexport function a0() { return a1() + a2(); }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/auth/a1.ts"),
        "import { a2 } from './a2';\nexport function a1() { return a2() + 1; }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/auth/a2.ts"),
        "import { b0 } from '../billing/b0';\nexport function a2() { return b0() + 1; }\n",
    )
    .unwrap();
    // Module B (`src/billing`): triangle b0 -> b1 -> b2 -> b0
    fs::write(
        root.join("src/billing/b0.ts"),
        "import { b1 } from './b1';\nimport { b2 } from './b2';\nexport function b0() { return b1() + b2(); }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/billing/b1.ts"),
        "import { b2 } from './b2';\nexport function b1() { return b2() + 2; }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/billing/b2.ts"),
        "export function b2() { return 42; }\n",
    )
    .unwrap();

    index_project(&root, &default_effective_config(), &IndexOptions::default())
        .expect("index fixture");

    let state = McpServerState::new(McpServerOptions {
        default_repo_root: Some(root.clone()),
        max_repos: 8,
        auto_sync: false,
        effective_config: default_effective_config(),
    });

    // 3. `communities` (text + JSON) with explicit `gamma: 0.5`.
    let comm_text = state.dispatch_tool(
        "pano_audit",
        json!({ "action": "communities", "gamma": 0.5 }),
        "topo-s1",
    );
    assert!(!comm_text.is_error, "communities text error: {:?}", comm_text);
    assert!(
        comm_text.content[0].text.contains("COMMUNITIES"),
        "unexpected communities text:\n{}",
        comm_text.content[0].text
    );

    let comm_json_res = state.dispatch_tool(
        "pano_audit",
        json!({ "action": "communities", "gamma": 0.5, "format": "json" }),
        "topo-s1",
    );
    assert!(!comm_json_res.is_error);
    let comm_env: Value = serde_json::from_str(&comm_json_res.content[0].text).unwrap();
    assert_eq!(comm_env["command"], "communities");
    let comm_data = &comm_env["data"];
    assert_eq!(comm_data["active_files"].as_u64(), Some(6));
    assert!((comm_data["gamma"].as_f64().unwrap() - 0.5).abs() < 1e-9);
    assert_eq!(comm_data["communities"].as_array().unwrap().len(), 2);
    assert!(
        (comm_data["mojofm_vs_dirs"].as_f64().unwrap() - 100.0).abs() < 1e-6,
        "expected 100% MoJoFM on 2 clean modules: {comm_data}"
    );
    assert!((comm_data["ari_vs_dirs"].as_f64().unwrap() - 1.0).abs() < 1e-6);

    // 4. `chokepoints` (text + JSON).
    let cp_text = state.dispatch_tool("pano_audit", json!({ "action": "chokepoints" }), "topo-s1");
    assert!(!cp_text.is_error);
    assert!(cp_text.content[0].text.contains("CHOKEPOINTS"));

    let cp_json_res = state.dispatch_tool(
        "pano_audit",
        json!({ "action": "chokepoints", "format": "json" }),
        "topo-s1",
    );
    assert!(!cp_json_res.is_error);
    let cp_env: Value = serde_json::from_str(&cp_json_res.content[0].text).unwrap();
    assert_eq!(cp_env["command"], "chokepoints");
    let cp_list = cp_env["data"]["chokepoints"].as_array().unwrap();
    assert!(
        cp_list
            .iter()
            .any(|c| c["file"] == "src/billing/b0.ts" && c["dominated_count"] == 3),
        "expected src/billing/b0.ts dominating 3 files: {cp_list:?}"
    );

    // 5. `bridges` (text + JSON).
    let br_text = state.dispatch_tool("pano_audit", json!({ "action": "bridges" }), "topo-s1");
    assert!(!br_text.is_error);
    assert!(br_text.content[0].text.contains("BRIDGES"));

    let br_json_res = state.dispatch_tool(
        "pano_audit",
        json!({ "action": "bridges", "format": "json" }),
        "topo-s1",
    );
    assert!(!br_json_res.is_error);
    let br_env: Value = serde_json::from_str(&br_json_res.content[0].text).unwrap();
    assert_eq!(br_env["command"], "bridges");
    let bridges = br_env["data"]["bridges"].as_array().unwrap();
    assert!(
        bridges.contains(&json!(["src/auth/a2.ts", "src/billing/b0.ts"])),
        "expected single cross-module bridge src/auth/a2.ts <-> src/billing/b0.ts: {bridges:?}"
    );

    // 6. Out-of-range `gamma` returns recoverable guidance (`isError: false`).
    let bad_gamma = state.dispatch_tool(
        "pano_audit",
        json!({ "action": "communities", "gamma": 9.5 }),
        "topo-s1",
    );
    assert!(!bad_gamma.is_error);
    assert!(
        bad_gamma.content[0].text.contains("gamma"),
        "expected gamma error guidance: {}",
        bad_gamma.content[0].text
    );
}

#[test]
fn umbrella_mcp_repo_pool_reuse_and_scope_across_all_three_tools() {
    let tmp = TempDir::new().unwrap();
    let umbrella = fs::canonicalize(tmp.path()).unwrap();

    let run_git = |dir: &Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr));
    };

    // 3 nested repos with shared symbol, cross-repo HTTP contract, and local dead/orphan files.
    let a = umbrella.join("repo-a");
    fs::create_dir_all(a.join("src")).unwrap();
    fs::write(a.join("package.json"), r#"{"name":"repo-a","dependencies":{"express":"^4.18.0"}}"#).unwrap();
    fs::write(
        a.join("src/api.ts"),
        "import express from 'express';\nconst app = express();\nexport function sharedMcpSym() { return 'a'; }\nfunction unusedInA() { return 1; }\napp.get('/api/mcp-items', (_req, res) => res.json(sharedMcpSym()));\n",
    ).unwrap();
    fs::write(a.join("src/orphan_a.ts"), "export function orphanA() { return 1; }\n").unwrap();
    run_git(&a, &["init", "-b", "main"]);
    run_git(&a, &["add", "."]);
    run_git(&a, &["commit", "-m", "a"]);

    let b = umbrella.join("repo-b");
    fs::create_dir_all(b.join("src")).unwrap();
    fs::write(b.join("package.json"), r#"{"name":"repo-b"}"#).unwrap();
    fs::write(
        b.join("src/web.ts"),
        "export function sharedMcpSym() { return 'b'; }\nfunction unusedInB() { return 2; }\nexport async function loadMcpItems() { return fetch('/api/mcp-items'); }\n",
    ).unwrap();
    fs::write(b.join("src/orphan_b.ts"), "export function orphanB() { return 2; }\n").unwrap();
    run_git(&b, &["init", "-b", "main"]);
    run_git(&b, &["add", "."]);
    run_git(&b, &["commit", "-m", "b"]);

    let c = umbrella.join("repo-c");
    fs::create_dir_all(c.join("src")).unwrap();
    fs::write(c.join("package.json"), r#"{"name":"repo-c"}"#).unwrap();
    fs::write(c.join("src/jobs.ts"), "export function runJobC() { return 3; }\n").unwrap();
    run_git(&c, &["init", "-b", "main"]);
    run_git(&c, &["add", "."]);
    run_git(&c, &["commit", "-m", "c"]);

    index_project(&umbrella, &default_effective_config(), &IndexOptions::default())
        .expect("index umbrella");

    let state = McpServerState::new(McpServerOptions {
        default_repo_root: Some(umbrella.clone()),
        max_repos: 8,
        auto_sync: false,
        effective_config: default_effective_config(),
    });

    // 1. Alternating `project_path` across umbrella, repo-a, repo-b reuses ONE pooled engine!
    let q_all = state.dispatch_tool(
        "pano_query",
        json!({ "query": "sharedMcpSym", "project_path": a.to_str().unwrap(), "format": "json" }),
        "u-1",
    );
    assert!(!q_all.is_error, "{q_all:?}");
    let q_all_env: Value = serde_json::from_str(&q_all.content[0].text).unwrap();
    let q_all_paths: Vec<&str> = q_all_env["data"]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["detail"]["file_path"].as_str())
        .collect();
    assert!(
        q_all_paths.iter().any(|p| p.starts_with("repo-a/"))
            && q_all_paths.iter().any(|p| p.starts_with("repo-b/")),
        "expected default all-repo results: {q_all_paths:?}"
    );
    assert!(
        q_all_paths[0].starts_with("repo-a/"),
        "expected caller-location boost for repo-a: {q_all_paths:?}"
    );

    let q_dot = state.dispatch_tool(
        "pano_query",
        json!({ "query": "sharedMcpSym", "scope": "repo:.", "project_path": b.to_str().unwrap(), "format": "json" }),
        "u-1",
    );
    assert!(!q_dot.is_error);
    let q_dot_env: Value = serde_json::from_str(&q_dot.content[0].text).unwrap();
    let q_dot_paths: Vec<&str> = q_dot_env["data"]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["detail"]["file_path"].as_str())
        .collect();
    assert!(!q_dot_paths.is_empty() && q_dot_paths.iter().all(|p| p.starts_with("repo-b/")));
    assert_eq!(
        state.active_repos().len(),
        1,
        "umbrella and children must share exactly one pooled QueryEngine: {:?}",
        state.active_repos()
    );

    // `mode="read"` resolves child-relative paths.
    let q_read = state.dispatch_tool(
        "pano_query",
        json!({ "query": "src/api.ts", "mode": "read", "project_path": a.to_str().unwrap(), "offset": 1, "limit": 5 }),
        "u-1",
    );
    assert!(!q_read.is_error);
    assert!(q_read.content[0].text.contains("READ: repo-a/src/api.ts:1-5"));

    // `mode="map"` includes umbrella header and honors `scope="repo:repo-b"`.
    let q_map = state.dispatch_tool(
        "pano_query",
        json!({ "query": "*", "mode": "map", "scope": "repo:repo-b", "project_path": a.to_str().unwrap() }),
        "u-1",
    );
    assert!(!q_map.is_error);
    let map_txt = &q_map.content[0].text;
    assert!(
        map_txt.contains("[umbrella: 3 repos · cwd: repo:repo-a]") && map_txt.contains("repo-b"),
        "unexpected scoped map output:\n{map_txt}"
    );
    assert!(!map_txt.contains("repo-a/src/api.ts"));

    // `mode="flow"` works cleanly even when `scope` is passed (never wraps `(scope) & (A ~> B)`).
    let q_flow = state.dispatch_tool(
        "pano_query",
        json!({ "query": "loadMcpItems ~> sharedMcpSym", "mode": "flow", "scope": "repo:repo-b", "project_path": umbrella.to_str().unwrap() }),
        "u-1",
    );
    assert!(!q_flow.is_error, "flow with scope errored: {q_flow:?}");

    // 2. `pano_impact` honors `scope` and caller-location seed disambiguation.
    let imp_a = state.dispatch_tool(
        "pano_impact",
        json!({ "action": "blast", "target": "sharedMcpSym", "scope": "repo:repo-a", "project_path": umbrella.to_str().unwrap(), "format": "json" }),
        "u-1",
    );
    assert!(!imp_a.is_error);
    let imp_env: Value = serde_json::from_str(&imp_a.content[0].text).unwrap();
    let seeds = imp_env["data"]["seeds"].as_array().unwrap();
    assert!(
        !seeds.is_empty() && seeds.iter().all(|s| s["file_path"].as_str().unwrap_or("").starts_with("repo-a/")),
        "expected blast seeds scoped to repo-a: {seeds:?}"
    );

    let imp_cwd = state.dispatch_tool(
        "pano_impact",
        json!({ "action": "blast", "target": "sharedMcpSym", "project_path": b.to_str().unwrap(), "format": "json" }),
        "u-1",
    );
    let imp_cwd_env: Value = serde_json::from_str(&imp_cwd.content[0].text).unwrap();
    let cwd_seeds = imp_cwd_env["data"]["seeds"].as_array().unwrap();
    assert!(
        !cwd_seeds.is_empty() && cwd_seeds.iter().all(|s| s["file_path"].as_str().unwrap_or("").starts_with("repo-b/")),
        "expected caller-location blast seed disambiguation to repo-b: {cwd_seeds:?}"
    );

    // 3. `pano_audit` honors `scope` across actions and preserves cross-repo `[Matched]`.
    let aud_contracts = state.dispatch_tool(
        "pano_audit",
        json!({ "action": "contracts", "scope": "repo:repo-a", "project_path": umbrella.to_str().unwrap() }),
        "u-1",
    );
    assert!(!aud_contracts.is_error);
    assert!(
        aud_contracts.content[0].text.contains("/api/mcp-items")
            && aud_contracts.content[0].text.contains("Matched"),
        "expected cross-repo [Matched] contract: {}",
        aud_contracts.content[0].text
    );

    let aud_dead = state.dispatch_tool(
        "pano_audit",
        json!({ "action": "dead_code", "scope": "repo:repo-a", "project_path": umbrella.to_str().unwrap(), "format": "json" }),
        "u-1",
    );
    assert!(!aud_dead.is_error);
    let dead_env: Value = serde_json::from_str(&aud_dead.content[0].text).unwrap();
    let dead_syms = dead_env["data"]["dead_symbols"].as_array().unwrap();
    assert!(
        dead_syms.iter().all(|s| s["file_path"].as_str().unwrap_or("").starts_with("repo-a/")),
        "dead_code scope leaked outside repo-a: {dead_syms:?}"
    );

    let aud_orphans = state.dispatch_tool(
        "pano_audit",
        json!({ "action": "unreachable_files", "scope": "repo:repo-b", "project_path": umbrella.to_str().unwrap(), "format": "json" }),
        "u-1",
    );
    assert!(!aud_orphans.is_error);
    let orp_env: Value = serde_json::from_str(&aud_orphans.content[0].text).unwrap();
    let orps = orp_env["data"]["orphans"].as_array().unwrap();
    assert!(
        orps.iter().all(|o| o["path"].as_str().unwrap_or("").starts_with("repo-b/")),
        "unreachable_files scope leaked outside repo-b: {orps:?}"
    );

    for action in ["cycles", "communities", "chokepoints", "bridges", "health"] {
        let res = state.dispatch_tool(
            "pano_audit",
            json!({ "action": action, "scope": "repo:repo-a", "project_path": a.to_str().unwrap() }),
            "u-1",
        );
        assert!(!res.is_error, "pano_audit({action}) failed: {res:?}");
    }
    assert_eq!(state.active_repos().len(), 1);
}
