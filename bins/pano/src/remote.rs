//! Synchronous zero-`tokio` HTTP/1.1 client for `pano publish` and `--remote` queries.
//!
//! Uses `std::net::TcpStream` directly so sync CLI commands never initialize a `tokio` runtime
//! and remain 100% offline-buildable with zero extra crate dependencies.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use pano_core::{Freshness, FreshnessMode, PanoEnvelope, VersionEnvelope};
use pano_storage::portable::{PortableUnpackOptions, unpack_portable_snapshot};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::cli::{Cli, PublishArgs, wants_json};
use crate::{emit_json, resolve_remote_token};

const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
struct ParsedHttpUrl {
    host: String,
    port: u16,
    base_path: String,
    host_header: String,
}

fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if trimmed.starts_with("https://") {
        return Err(format!(
            "HTTPS remote URL '{raw}' requires a TLS proxy or http:// loopback endpoint in offline std HTTP mode"
        ));
    } else {
        return Err(format!(
            "unsupported remote URL '{raw}': expected `http://host[:port]`"
        ));
    };

    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    if authority.is_empty() {
        return Err(format!("invalid remote URL '{raw}': missing host"));
    }

    let (host, port) = if let Some(bracket_end) = authority.strip_prefix('[').and_then(|s| s.find(']')) {
        let host_v6 = &authority[1..=bracket_end];
        let after = &authority[bracket_end + 2..];
        let port = if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port in URL '{raw}'"))?
        } else if after.is_empty() {
            80
        } else {
            return Err(format!("invalid IPv6 authority in URL '{raw}'"));
        };
        (format!("[{host_v6}]"), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port in URL '{raw}'"))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 80)
    };

    let host_header = if port == 80 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    Ok(ParsedHttpUrl {
        host,
        port,
        base_path: path_part.trim_end_matches('/').to_string(),
        host_header,
    })
}

pub fn http_request(
    method: &str,
    base_url: &str,
    path: &str,
    content_type: Option<&str>,
    token: Option<&str>,
    body: &[u8],
) -> Result<HttpResponse, String> {
    let parsed = parse_http_url(base_url)?;
    let connect_host = parsed.host.trim_start_matches('[').trim_end_matches(']');
    let addr_str = format!("{connect_host}:{}", parsed.port);
    let sock_addr = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve remote '{addr_str}': {e}"))?
        .next()
        .ok_or_else(|| format!("no socket address resolved for '{addr_str}'"))?;

    let mut stream = TcpStream::connect_timeout(&sock_addr, HTTP_CONNECT_TIMEOUT)
        .map_err(|e| format!("failed to connect to remote '{base_url}': {e}"))?;
    let _ = stream.set_read_timeout(Some(HTTP_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_IO_TIMEOUT));

    let full_path = if path.starts_with('/') {
        format!("{}{}", parsed.base_path, path)
    } else {
        format!("{}/{}", parsed.base_path, path)
    };

    let mut req_head = format!(
        "{method} {full_path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\nUser-Agent: panograph/{}\r\n",
        parsed.host_header,
        body.len(),
        env!("CARGO_PKG_VERSION")
    );
    if let Some(ct) = content_type {
        req_head.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    if let Some(tok) = token {
        if !tok.is_empty() {
            req_head.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
    }
    req_head.push_str("\r\n");

    stream
        .write_all(req_head.as_bytes())
        .map_err(|e| format!("failed to write HTTP headers to '{base_url}': {e}"))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .map_err(|e| format!("failed to write HTTP body to '{base_url}': {e}"))?;
    }
    stream
        .flush()
        .map_err(|e| format!("failed to flush HTTP request to '{base_url}': {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader
        .read_line(&mut status_line)
        .map_err(|e| format!("failed to read HTTP status from '{base_url}': {e}"))?;
    if n == 0 {
        return Err(format!("remote '{base_url}' closed connection without response"));
    }

    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line: {}", status_line.trim()))?;

    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .map_err(|e| format!("failed to read HTTP response headers: {e}"))?;
        if read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));

    let mut resp_body = Vec::new();
    if is_chunked {
        loop {
            let mut size_line = String::new();
            let read = reader
                .read_line(&mut size_line)
                .map_err(|e| format!("failed to read chunk size: {e}"))?;
            if read == 0 {
                break;
            }
            let hex_part = size_line.split(';').next().unwrap_or("").trim();
            let chunk_len = usize::from_str_radix(hex_part, 16)
                .map_err(|_| format!("invalid chunk size '{hex_part}'"))?;
            if chunk_len == 0 {
                // Drain trailing CRLF.
                let mut trailer = String::new();
                let _ = reader.read_line(&mut trailer);
                break;
            }
            let start = resp_body.len();
            resp_body.resize(start + chunk_len, 0);
            reader
                .read_exact(&mut resp_body[start..])
                .map_err(|e| format!("failed to read chunk body: {e}"))?;
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf);
        }
    } else if let Some(len) = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        resp_body.resize(len, 0);
        reader
            .read_exact(&mut resp_body)
            .map_err(|e| format!("failed to read HTTP body ({len} bytes): {e}"))?;
    } else {
        reader
            .read_to_end(&mut resp_body)
            .map_err(|e| format!("failed to read HTTP body: {e}"))?;
    }

    Ok(HttpResponse {
        status,
        body: resp_body,
    })
}

/// Execute a remote `POST /v1/query` request against `remote_url`.
pub fn remote_v1_query(
    remote_url: &str,
    token: Option<&str>,
    tool: &str,
    format: &str,
    args: Value,
) -> Result<HttpResponse, String> {
    let payload = json!({
        "tool": tool,
        "format": format,
        "args": args,
    });
    let bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let resp = http_request(
        "POST",
        remote_url,
        "/v1/query",
        Some("application/json"),
        token,
        &bytes,
    )?;
    if !(200..300).contains(&resp.status) {
        let body_text = String::from_utf8_lossy(&resp.body);
        return Err(format!(
            "remote /v1/query failed with HTTP {}: {}",
            resp.status,
            body_text.trim()
        ));
    }
    Ok(resp)
}

#[derive(Debug, Serialize, Deserialize)]
struct PublishServerResponse {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    repo: String,
    #[serde(default)]
    commit: String,
    #[serde(default)]
    epoch: u64,
    #[serde(default)]
    content_hash: String,
    #[serde(default)]
    bytes: u64,
    #[serde(default)]
    ref_updated: String,
}

#[derive(Debug, Serialize)]
struct PublishCliReport {
    remote: String,
    repo: String,
    commit: String,
    bundle: String,
    epoch: u64,
    content_hash: String,
    bytes: u64,
    ref_updated: String,
    elapsed_ms: u64,
}

/// Validate a portable `.tar.zst` bundle locally using `pano_storage::portable`
/// (ensuring zero absolute paths / valid `xxh3_128` / valid SQLite integrity)
/// and stream `PUT /v1/snapshots/{repo}/{commit}` with `Authorization: Bearer`.
pub fn run_publish(cli: &Cli, args: &PublishArgs) -> Result<ExitCode, String> {
    let started = Instant::now();
    let remote_url = cli
        .remote
        .clone()
        .or_else(|| std::env::var("PANO_REMOTE_URL").ok().filter(|s| !s.trim().is_empty()))
        .ok_or_else(|| "missing `--remote <URL>` (or `PANO_REMOTE_URL`) for `pano publish`".to_string())?;

    if !args.bundle.is_file() {
        return Err(format!(
            "portable snapshot bundle not found at '{}'",
            args.bundle.display()
        ));
    }

    // Validate bundle locally before uploading via isolated temporary unpack.
    let bundle_meta = validate_bundle_locally(&args.bundle)?;

    let repo_name = args
        .repo_name
        .as_deref()
        .or_else(|| cli.repo.as_ref().and_then(|p| p.to_str()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing `--repo <NAME>` for `pano publish`".to_string())?
        .to_string();

    let commit = args
        .commit
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            let oid = bundle_meta.manifest.base_commit_oid.trim();
            if oid.is_empty() {
                None
            } else {
                Some(oid.to_string())
            }
        })
        .ok_or_else(|| {
            "missing `--commit <SHA>` (and bundle manifest has empty `base_commit_oid`)".to_string()
        })?;

    let token = resolve_remote_token(cli, None);
    let payload = fs::read(&args.bundle)
        .map_err(|e| format!("failed to read bundle '{}': {e}", args.bundle.display()))?;

    let path = format!("/v1/snapshots/{repo_name}/{commit}");
    let resp = http_request(
        "PUT",
        &remote_url,
        &path,
        Some("application/zstd"),
        token.as_deref(),
        &payload,
    )?;

    if !(200..300).contains(&resp.status) {
        let err_body = String::from_utf8_lossy(&resp.body);
        return Err(format!(
            "publish failed with HTTP {}: {}",
            resp.status,
            err_body.trim()
        ));
    }

    let parsed: PublishServerResponse = serde_json::from_slice(&resp.body).unwrap_or(PublishServerResponse {
        ok: true,
        repo: repo_name.clone(),
        commit: commit.clone(),
        epoch: bundle_meta.manifest.epoch,
        content_hash: String::new(),
        bytes: payload.len() as u64,
        ref_updated: String::new(),
    });

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let report = PublishCliReport {
        remote: remote_url,
        repo: if parsed.repo.is_empty() { repo_name } else { parsed.repo },
        commit: if parsed.commit.is_empty() { commit } else { parsed.commit },
        bundle: args.bundle.display().to_string(),
        epoch: if parsed.epoch == 0 {
            bundle_meta.manifest.epoch
        } else {
            parsed.epoch
        },
        content_hash: parsed.content_hash,
        bytes: if parsed.bytes == 0 {
            payload.len() as u64
        } else {
            parsed.bytes
        },
        ref_updated: parsed.ref_updated,
        elapsed_ms,
    };

    if wants_json(cli) {
        let freshness = Freshness {
            mode: FreshnessMode::Fresh,
            sync_ms: elapsed_ms as f64,
            dirty_files_synced: 0,
            read_only: false,
            legacy_compat: false,
            worktree_overlay: false,
        };
        let env = PanoEnvelope::new(
            "publish",
            Some(format!("{}/{}", report.repo, report.commit)),
            report.remote.clone(),
            report.epoch,
            freshness,
            report,
        );
        return Ok(emit_json(&env));
    }

    println!("Panograph publish complete");
    println!("  remote:  {}", report.remote);
    println!("  target:  {}/{}", report.repo, report.commit);
    println!("  epoch:   {}", report.epoch);
    println!("  bytes:   {}", report.bytes);
    if !report.content_hash.is_empty() {
        println!("  sha256:  {}", report.content_hash);
    }
    println!("  elapsed: {} ms", report.elapsed_ms);
    Ok(ExitCode::SUCCESS)
}

fn validate_bundle_locally(bundle_path: &Path) -> Result<pano_storage::portable::PortableBundleMetadata, String> {
    let unique = format!(
        "pano-publish-validate-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let stage = std::env::temp_dir().join(unique);
    let _ = fs::create_dir_all(&stage);
    let res = unpack_portable_snapshot(
        bundle_path,
        &stage,
        &PortableUnpackOptions {
            current_envelope: VersionEnvelope::current(),
            expected_repo_fingerprint: None,
            expected_commit_oid: None,
            ro_cache_dir: Some(stage.join("ro-cache")),
        },
    )
    .map_err(|e| format!("portable bundle validation failed: {e}"));
    let _ = fs::remove_dir_all(&stage);
    res
}
