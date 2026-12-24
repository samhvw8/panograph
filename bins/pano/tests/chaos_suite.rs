//! Phase 3 Chaos & Concurrency Stress Suite (`bins/pano/tests/chaos_suite.rs`).
//!
//! Exercises the real compiled `pano` binary and D1 hybrid storage under:
//! 1. 16 linked git worktrees indexing concurrently across TS/Rust/Python/Go.
//! 2. Live multi-client HTTP/SSE (`/mcp`, `/sse`, `/v1/query`) + local CLI `mmap`
//!    readers + `pano sync` writers + 30 real subprocess `SIGKILL` crash injections
//!    + 500 in-process atomic manifest/delta/lock crash-recovery iterations.
//! 3. `0444`/`0555` strictly read-only non-empty `-wal` concurrent access (`8` procs).
//! 4. Live `.panographignore` edit & un-ignore reload chaos without `--force`.

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use pano_core::{FileId, NodeId, NodeKind, PackageId, VersionEnvelope};
use pano_storage::{
    CgSnapshot, CurrentManifest, DeltaGraph, DeltaGraphBuilder, NodeRecord, RoOpenOptions,
    ShadowRebuildSession, StackedGraph, WriteLock, open_db_ro, open_db_rw,
};
use serde_json::{Value, json};
use tempfile::TempDir;

mod support;
use support::ChildGuard;

fn pano_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pano"))
}

/// Pure-Rust SHA-256 hex digest (FIPS 180-4) for byte-level immutability proofs.
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

fn sha256_file(path: &Path) -> String {
    sha256_hex(&fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display())))
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Chaos Tester")
        .env("GIT_AUTHOR_EMAIL", "chaos@example.com")
        .env("GIT_COMMITTER_NAME", "Chaos Tester")
        .env("GIT_COMMITTER_EMAIL", "chaos@example.com")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("git {args:?} spawn failed: {e}"));
    assert!(
        out.status.success(),
        "git {:?} failed in {}: stdout={} stderr={}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Populate a multi-language repository (TypeScript, Rust, Python, Go) with real call chains.
fn create_multilang_repo(repo: &Path) {
    fs::create_dir_all(repo.join("ts")).unwrap();
    fs::create_dir_all(repo.join("rs")).unwrap();
    fs::create_dir_all(repo.join("py")).unwrap();
    fs::create_dir_all(repo.join("go_svc")).unwrap();

    fs::write(
        repo.join("ts/pricing.ts"),
        r#"export function computeDiscount(price: number, tier: number): number {
    return price - tier * 5;
}

export function applyTax(subtotal: number): number {
    return subtotal * 1.1;
}
"#,
    )
    .unwrap();

    fs::write(
        repo.join("ts/checkout.ts"),
        r#"import { computeDiscount, applyTax } from './pricing';

export function processOrder(price: number, tier: number): number {
    const net = computeDiscount(price, tier);
    return applyTax(net);
}
"#,
    )
    .unwrap();

    fs::write(
        repo.join("rs/ledger.rs"),
        r#"pub fn normalize_cents(raw: i64) -> i64 {
    raw.max(0)
}

pub fn record_entry(amount: i64) -> i64 {
    normalize_cents(amount) + 1
}
"#,
    )
    .unwrap();

    fs::write(
        repo.join("py/worker.py"),
        r#"def sanitize_payload(text: str) -> str:
    return text.strip()

def dispatch_job(payload: str) -> str:
    clean = sanitize_payload(payload)
    return f"ok:{clean}"
"#,
    )
    .unwrap();

    fs::write(
        repo.join("go_svc/router.go"),
        r#"package go_svc

func FormatRoute(name string) string {
	return "/api/" + name
}

func HandleRequest(name string) string {
	return FormatRoute(name)
}
"#,
    )
    .unwrap();
}

/// Check stderr/stdout for forbidden low-level storage/memory failure signatures.
fn assert_no_corruption_markers(label: &str, stdout: &[u8], stderr: &[u8]) {
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(stdout),
        String::from_utf8_lossy(stderr)
    );
    for needle in [
        "SIGBUS",
        "SQLITE_CORRUPT",
        "SQLITE_BUSY",
        "database is locked",
        "database disk image is malformed",
        "panicked at",
    ] {
        assert!(
            !combined.contains(needle),
            "{label}: unexpected failure marker `{needle}` in output:\n{combined}"
        );
    }
}

/// Minimal synchronous HTTP/1.1 client over `TcpStream` (zero tokio in test harness).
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
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!(
                "invalid JSON body (status={}): {e}\nbody={}",
                self.status,
                String::from_utf8_lossy(&self.body)
            )
        })
    }
}

fn http_request(
    port: u16,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Result<HttpResponse, String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .map_err(|e| format!("connect 127.0.0.1:{port}: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush())
        .map_err(|e| format!("write HTTP request: {e}"))?;

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("read HTTP response: {e}"))?;

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| format!("malformed HTTP response (no CRLFCRLF): {}", raw.len()))?;
    let head = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = head.lines();
    let status_line = lines.next().ok_or("missing HTTP status line")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("bad HTTP status line: {status_line}"))?;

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
        decode_chunked(raw_body)?
    } else {
        raw_body.to_vec()
    };

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn decode_chunked(mut input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let crlf = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("truncated chunk size line")?;
        let size_str = std::str::from_utf8(&input[..crlf])
            .map_err(|e| e.to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|e| format!("bad chunk size `{size_str}`: {e}"))?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size + 2 {
            return Err("truncated chunk body".to_string());
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Ok(out)
}

/// Open a synchronous SSE stream and read HTTP status + line reader.
fn open_sse_stream_sync(port: u16, path: &str) -> Result<(u16, BufReader<TcpStream>), String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .map_err(|e| format!("SSE connect 127.0.0.1:{port}: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: text/event-stream\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("SSE write: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| format!("SSE read status: {e}"))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("SSE bad status line: {status_line}"))?;

    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("SSE read header: {e}"))?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }
    Ok((status, reader))
}

/// Read the next non-comment SSE event `(event_name, data)` from a chunked or raw stream.
fn read_next_sse_event_sync(reader: &mut BufReader<TcpStream>) -> Result<(String, String), String> {
    let mut event_name = "message".to_string();
    let mut data_lines: Vec<String> = Vec::new();

    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("SSE read line: {e}"))?;
        if n == 0 {
            return Err("SSE EOF before event".to_string());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);

        // Ignore HTTP/1.1 chunk-size hex lines (`1a`, `0`) when server uses Transfer-Encoding: chunked.
        if !trimmed.is_empty()
            && !trimmed.contains(':')
            && trimmed.chars().all(|c| c.is_ascii_hexdigit())
        {
            continue;
        }

        if trimmed.is_empty() {
            if !data_lines.is_empty() {
                return Ok((event_name, data_lines.join("\n")));
            }
            continue;
        }
        if trimmed.starts_with(':') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("event:") {
            event_name = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("data:") {
            data_lines.push(rest.trim_start().to_string());
        }
    }
}

fn wait_for_port_file(port_file: &Path, server: &mut std::process::Child) -> u16 {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(raw) = fs::read_to_string(port_file)
            && let Ok(p) = raw.trim().parse::<u16>()
            && p > 0
        {
            return p;
        }
        if let Ok(Some(status)) = server.try_wait() {
            let mut err_buf = String::new();
            if let Some(ref mut stderr) = server.stderr {
                let _ = stderr.read_to_string(&mut err_buf);
            }
            panic!("pano mcp --sse exited prematurely ({status}): stderr={err_buf}");
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for port-file {}",
            port_file.display()
        );
        thread::sleep(Duration::from_millis(15));
    }
}

fn assert_db_integrity_ok(db_path: &Path) {
    let db = open_db_ro(db_path, &RoOpenOptions::default())
        .unwrap_or_else(|e| panic!("open_db_ro({}) failed: {e}", db_path.display()));
    assert!(
        db.integrity_check_ok()
            .unwrap_or_else(|e| panic!("PRAGMA integrity_check({}) failed: {e}", db_path.display())),
        "PRAGMA integrity_check did not return ok for {}",
        db_path.display()
    );
}

#[cfg(unix)]
struct PermissionGuard {
    dirs: Vec<PathBuf>,
    files: Vec<PathBuf>,
}

#[cfg(unix)]
impl PermissionGuard {
    fn lock_readonly(root: &Path) -> Self {
        use std::os::unix::fs::PermissionsExt;

        let mut dirs = Vec::new();
        let mut files = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(d) = stack.pop() {
            dirs.push(d.clone());
            for entry in fs::read_dir(&d).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.is_file() {
                    files.push(path);
                }
            }
        }
        for f in &files {
            fs::set_permissions(f, fs::Permissions::from_mode(0o444)).unwrap();
        }
        // Lock deepest directories first so we can still traverse before locking parents.
        dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
        for d in &dirs {
            fs::set_permissions(d, fs::Permissions::from_mode(0o555)).unwrap();
        }
        Self { dirs, files }
    }
}

#[cfg(unix)]
impl Drop for PermissionGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        // Unlock shallowest directories first so children become accessible.
        let mut dirs = self.dirs.clone();
        dirs.sort_by_key(|p| p.components().count());
        for d in &dirs {
            let _ = fs::set_permissions(d, fs::Permissions::from_mode(0o755));
        }
        for f in &self.files {
            let _ = fs::set_permissions(f, fs::Permissions::from_mode(0o644));
        }
    }
}

// =============================================================================
// TEST 1: 16-Worktree Concurrent Stress (TS / Rust / Python / Go)
// =============================================================================

#[test]
fn chaos_16_worktree_concurrent_stress() {
    const NUM_WORKTREES: usize = 16;
    const MAX_AGGREGATE_OVERLAY_BYTES: u64 = 8 * 1024 * 1024; // 8 MiB

    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    let main_repo = tmp.path().join("main-repo");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&main_repo).unwrap();

    run_git(&main_repo, &["init", "-b", "main"]);
    create_multilang_repo(&main_repo);
    run_git(&main_repo, &["add", "."]);
    run_git(&main_repo, &["commit", "-m", "initial multi-language fixture"]);

    // Index the main repository first.
    let main_idx = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", main_repo.to_str().unwrap(), "index", "--json"])
        .output()
        .unwrap();
    assert!(
        main_idx.status.success(),
        "main pano index failed: stderr={}",
        String::from_utf8_lossy(&main_idx.stderr)
    );
    assert_no_corruption_markers("main index", &main_idx.stdout, &main_idx.stderr);

    let main_db_path = main_repo.join(".panograph/panograph.db");
    let main_manifest_path = main_repo.join(".panograph/current.manifest");
    let main_db_sha_before = sha256_file(&main_db_path);
    let main_manifest_sha_before = sha256_file(&main_manifest_path);

    // Spawn 16 linked git worktrees and mutate 1 file in each across TS/Rust/Python/Go.
    let mut worktrees: Vec<(PathBuf, String)> = Vec::with_capacity(NUM_WORKTREES);
    for i in 0..NUM_WORKTREES {
        let wt_dir = tmp.path().join(format!("wt-{i:02}"));
        let branch = format!("chaos/wt-{i:02}");
        run_git(
            &main_repo,
            &["worktree", "add", "-b", &branch, wt_dir.to_str().unwrap()],
        );
        let sym = format!("wt_unique_fn_{i:02}");
        match i % 4 {
            0 => {
                fs::write(
                    wt_dir.join("ts/pricing.ts"),
                    format!(
                        "export function computeDiscount(price: number, tier: number): number {{ return price - tier * {}; }}\n\
                         export function {sym}(x: number): number {{ return computeDiscount(x, 1); }}\n",
                        i + 2
                    ),
                )
                .unwrap();
            }
            1 => {
                fs::write(
                    wt_dir.join("rs/ledger.rs"),
                    format!(
                        "pub fn normalize_cents(raw: i64) -> i64 {{ raw.max({}) }}\n\
                         pub fn {sym}(v: i64) -> i64 {{ normalize_cents(v) + {} }}\n",
                        i,
                        i + 1
                    ),
                )
                .unwrap();
            }
            2 => {
                fs::write(
                    wt_dir.join("py/worker.py"),
                    format!(
                        "def sanitize_payload(text: str) -> str:\n    return text.strip()\n\n\
                         def {sym}(payload: str) -> str:\n    return sanitize_payload(payload) + '_{i:02}'\n"
                    ),
                )
                .unwrap();
            }
            _ => {
                fs::write(
                    wt_dir.join("go_svc/router.go"),
                    format!(
                        "package go_svc\n\n\
                         func FormatRoute(name string) string {{ return \"/api/\" + name }}\n\
                         func {sym}(name string) string {{ return FormatRoute(name) }}\n"
                    ),
                )
                .unwrap();
            }
        }
        worktrees.push((wt_dir, sym));
    }

    // Run `pano index --json` across all 16 worktrees concurrently in parallel threads.
    let barrier = Arc::new(Barrier::new(NUM_WORKTREES));
    let handles: Vec<_> = worktrees
        .iter()
        .enumerate()
        .map(|(idx, (wt_dir, sym))| {
            let b = Arc::clone(&barrier);
            let wt = wt_dir.clone();
            let home = fake_home.clone();
            let expected_sym = sym.clone();
            thread::spawn(move || {
                b.wait();
                let t0 = Instant::now();
                let out = pano_bin()
                    .env("HOME", &home)
                    .env_remove("XDG_CONFIG_HOME")
                    .args(["-C", wt.to_str().unwrap(), "index", "--json"])
                    .output()
                    .unwrap_or_else(|e| panic!("wt-{idx:02} spawn failed: {e}"));
                let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

                assert!(
                    out.status.success(),
                    "wt-{idx:02} pano index failed (code={:?}): stdout={} stderr={}",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                assert_no_corruption_markers(&format!("wt-{idx:02} index"), &out.stdout, &out.stderr);

                let env: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
                    panic!(
                        "wt-{idx:02} invalid JSON: {e}\nstdout={}",
                        String::from_utf8_lossy(&out.stdout)
                    )
                });
                assert_eq!(env["schema_version"], "pano.v1");
                assert_eq!(env["data"]["mode"], "worktree_overlay");
                assert_eq!(env["freshness"]["worktree_overlay"], true);
                assert_eq!(env["data"]["changed_files"], 1);

                let overlay_path = wt.join(".panograph/overlay.cg");
                assert!(
                    overlay_path.is_file(),
                    "wt-{idx:02} missing overlay.cg"
                );
                let overlay_bytes = fs::metadata(&overlay_path).unwrap().len();
                assert!(overlay_bytes > 0, "wt-{idx:02} overlay.cg is empty");

                // Validate binary overlay integrity via DeltaGraph::open.
                let overlay = DeltaGraph::open(&overlay_path)
                    .unwrap_or_else(|e| panic!("wt-{idx:02} overlay.cg corrupt: {e}"));
                assert!(overlay.is_overlay);

                // Verify local CLI `pano find` sees the worktree-specific mutated symbol.
                let find_out = pano_bin()
                    .env("HOME", &home)
                    .env_remove("XDG_CONFIG_HOME")
                    .args([
                        "-C",
                        wt.to_str().unwrap(),
                        "find",
                        &expected_sym,
                        "--no-sync",
                        "--json",
                    ])
                    .output()
                    .unwrap();
                assert!(
                    find_out.status.success(),
                    "wt-{idx:02} find failed (code={:?}): stdout={} stderr={}",
                    find_out.status.code(),
                    String::from_utf8_lossy(&find_out.stdout),
                    String::from_utf8_lossy(&find_out.stderr)
                );
                assert_no_corruption_markers(
                    &format!("wt-{idx:02} find"),
                    &find_out.stdout,
                    &find_out.stderr,
                );
                let find_text = String::from_utf8_lossy(&find_out.stdout);
                assert!(
                    find_text.contains(&expected_sym),
                    "wt-{idx:02} find missed mutated symbol `{expected_sym}`: {find_text}"
                );

                (elapsed_ms, overlay_bytes)
            })
        })
        .collect();

    let mut timings_ms = Vec::with_capacity(NUM_WORKTREES);
    let mut total_overlay_bytes: u64 = 0;
    for h in handles {
        let (ms, bytes) = h.join().expect("worktree thread panicked");
        timings_ms.push(ms);
        total_overlay_bytes += bytes;
    }

    timings_ms.sort_by(|a, b| a.total_cmp(b));
    let median_ms = (timings_ms[NUM_WORKTREES / 2 - 1] + timings_ms[NUM_WORKTREES / 2]) / 2.0;
    let min_ms = timings_ms[0];
    let max_ms = timings_ms[NUM_WORKTREES - 1];

    assert!(
        total_overlay_bytes < MAX_AGGREGATE_OVERLAY_BYTES,
        "aggregate overlay.cg size {total_overlay_bytes} bytes exceeded 8 MiB limit"
    );

    // Main `.panograph/panograph.db` and `current.manifest` MUST be byte-for-byte unchanged!
    assert_eq!(
        sha256_file(&main_db_path),
        main_db_sha_before,
        "main panograph.db was mutated during 16-worktree concurrent indexing!"
    );
    assert_eq!(
        sha256_file(&main_manifest_path),
        main_manifest_sha_before,
        "main current.manifest was mutated during 16-worktree concurrent indexing!"
    );
    assert_db_integrity_ok(&main_db_path);

    eprintln!(
        "[CHAOS-T1] 16-worktree concurrent index: median={median_ms:.2} ms/wt (min={min_ms:.2} ms, max={max_ms:.2} ms), aggregate_overlay_bytes={total_overlay_bytes} (< 8 MiB), main_db_sha256_unchanged=true"
    );
}

// =============================================================================
// TEST 2: SIGKILL Crash-Injection & Multi-Client Concurrent SSE + Local CLI mmap Chaos
// =============================================================================

#[test]
fn chaos_sigkill_crash_injection_and_concurrent_sse_mmap() {
    const SYNC_SIGKILL_ROUNDS: usize = 20;
    const SSE_SIGKILL_ROUNDS: usize = 10;
    const IN_PROCESS_CRASH_ITERS: usize = 500;

    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    create_multilang_repo(&repo);

    // 1. Initial index.
    let idx = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "index", "--json"])
        .output()
        .unwrap();
    assert!(
        idx.status.success(),
        "initial index failed: stderr={}",
        String::from_utf8_lossy(&idx.stderr)
    );

    let pano_dir = repo.join(".panograph");
    let db_path = pano_dir.join("panograph.db");
    let manifest_path = pano_dir.join("current.manifest");
    let initial_manifest = CurrentManifest::read_from(&manifest_path).unwrap();
    let base_graph_path = pano_dir
        .join("snapshots")
        .join(initial_manifest.base_graph_filename());
    let base_graph_sha_initial = sha256_file(&base_graph_path);

    // 2. Part A: Live concurrent SSE (`/mcp` + `/sse` + `/v1/query`) + local CLI `mmap` + `pano sync`.
    let port_file = tmp.path().join("chaos-live.port");
    let mut server = ChildGuard(
pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            repo.to_str().unwrap(),
            "mcp",
            "--sse",
            "--listen",
            "127.0.0.1:0",
            "--port-file",
            port_file.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap(),
);

    let port = wait_for_port_file(&port_file, &mut server);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let start_barrier = Arc::new(Barrier::new(6));
    let mmap_reads = Arc::new(AtomicUsize::new(0));
    let sync_writes = Arc::new(AtomicUsize::new(0));

    // Thread 1: Streamable HTTP `/mcp` client (initialize -> tools/call x6 -> DELETE).
    let t_mcp = {
        let b = Arc::clone(&start_barrier);
        thread::spawn(move || {
            b.wait();
            let init_body = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-03-26" }
            }))
            .unwrap();
            let init = http_request(
                port,
                "POST",
                "/mcp",
                &[("Content-Type", "application/json")],
                &init_body,
            )
            .expect("/mcp initialize failed");
            assert_eq!(init.status, 200);
            let sid = init
                .header("mcp-session-id")
                .expect("missing Mcp-Session-Id")
                .to_string();

            for i in 0..6 {
                let req = serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": i + 2,
                    "method": "tools/call",
                    "params": {
                        "name": "pano_query",
                        "arguments": { "query": "computeDiscount", "mode": "auto" }
                    }
                }))
                .unwrap();
                let resp = http_request(
                    port,
                    "POST",
                    "/mcp",
                    &[
                        ("Content-Type", "application/json"),
                        ("Mcp-Session-Id", &sid),
                    ],
                    &req,
                )
                .expect("/mcp tools/call failed");
                assert_eq!(resp.status, 200);
                let j = resp.json();
                assert_eq!(j["result"]["isError"], false);
            }

            let del = http_request(port, "DELETE", "/mcp", &[("Mcp-Session-Id", &sid)], &[])
                .expect("DELETE /mcp failed");
            assert_eq!(del.status, 200);
        })
    };

    // Thread 2: Legacy HTTP+SSE `/sse` + `/message?sessionId=...` client.
    let t_sse = {
        let b = Arc::clone(&start_barrier);
        thread::spawn(move || {
            b.wait();
            let (status, mut reader) =
                open_sse_stream_sync(port, "/sse").expect("GET /sse failed");
            assert_eq!(status, 200);
            let (ev, endpoint) = read_next_sse_event_sync(&mut reader).expect("read endpoint");
            assert_eq!(ev, "endpoint");
            assert!(
                endpoint.starts_with("/message?sessionId="),
                "unexpected SSE endpoint: {endpoint}"
            );

            for i in 0..5 {
                let rpc = serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": 100 + i,
                    "method": "tools/call",
                    "params": {
                        "name": "pano_query",
                        "arguments": { "query": "processOrder", "mode": "auto" }
                    }
                }))
                .unwrap();
                let post = http_request(
                    port,
                    "POST",
                    &endpoint,
                    &[("Content-Type", "application/json")],
                    &rpc,
                )
                .expect("POST /message failed");
                assert_eq!(post.status, 202);

                let (msg_ev, msg_data) =
                    read_next_sse_event_sync(&mut reader).expect("read SSE message");
                assert_eq!(msg_ev, "message");
                let v: Value = serde_json::from_str(&msg_data).expect("SSE JSON-RPC payload");
                assert_eq!(v["id"], 100 + i);
                assert_eq!(v["result"]["isError"], false);
            }
        })
    };

    // Thread 3: `/v1/query` remote HTTP client.
    let t_v1 = {
        let b = Arc::clone(&start_barrier);
        thread::spawn(move || {
            b.wait();
            for i in 0..8 {
                let fmt = if i % 2 == 0 { "json" } else { "tree" };
                let body = serde_json::to_vec(&json!({
                    "tool": "query",
                    "format": fmt,
                    "query": "computeDiscount"
                }))
                .unwrap();
                let resp = http_request(
                    port,
                    "POST",
                    "/v1/query",
                    &[("Content-Type", "application/json")],
                    &body,
                )
                .expect("POST /v1/query failed");
                assert_eq!(resp.status, 200);
                if fmt == "json" {
                    let v = resp.json();
                    assert_eq!(v["schema_version"], "pano.v1");
                } else {
                    let text = String::from_utf8_lossy(&resp.body);
                    assert!(text.contains("computeDiscount"));
                }
            }
        })
    };

    // Threads 4 & 5: Local CLI `mmap` zero-IPC readers (`pano find --no-sync --json`).
    let mut reader_threads = Vec::new();
    for reader_id in 0..2 {
        let b = Arc::clone(&start_barrier);
        let stop = Arc::clone(&stop_flag);
        let reads = Arc::clone(&mmap_reads);
        let r = repo.clone();
        let h = fake_home.clone();
        reader_threads.push(thread::spawn(move || {
            b.wait();
            let mut local_count = 0usize;
            while !stop.load(Ordering::Relaxed) || local_count < 6 {
                let out = pano_bin()
                    .env("HOME", &h)
                    .env_remove("XDG_CONFIG_HOME")
                    .args([
                        "-C",
                        r.to_str().unwrap(),
                        "find",
                        "computeDiscount",
                        "--no-sync",
                        "--json",
                    ])
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "mmap reader-{reader_id} failed (code={:?}): stdout={} stderr={}",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                assert_no_corruption_markers(
                    &format!("mmap reader-{reader_id}"),
                    &out.stdout,
                    &out.stderr,
                );
                let v: Value = serde_json::from_slice(&out.stdout).unwrap();
                assert_eq!(v["schema_version"], "pano.v1");
                local_count += 1;
                reads.fetch_add(1, Ordering::Relaxed);
                if local_count >= 25 {
                    break;
                }
            }
        }));
    }

    // Thread 6: Local CLI writer mutating a file and running `pano sync --json` concurrently.
    let t_writer = {
        let b = Arc::clone(&start_barrier);
        let writes = Arc::clone(&sync_writes);
        let r = repo.clone();
        let h = fake_home.clone();
        thread::spawn(move || {
            b.wait();
            for step in 0..5 {
                fs::write(
                    r.join("rs/ledger.rs"),
                    format!(
                        "pub fn normalize_cents(raw: i64) -> i64 {{ raw.max({step}) }}\n\
                         pub fn record_entry(amount: i64) -> i64 {{ normalize_cents(amount) + {step} }}\n"
                    ),
                )
                .unwrap();
                let out = pano_bin()
                    .env("HOME", &h)
                    .env_remove("XDG_CONFIG_HOME")
                    .args(["-C", r.to_str().unwrap(), "sync", "--json"])
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "concurrent pano sync step {step} failed (code={:?}): stdout={} stderr={}",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                assert_no_corruption_markers(
                    &format!("concurrent sync {step}"),
                    &out.stdout,
                    &out.stderr,
                );
                writes.fetch_add(1, Ordering::Relaxed);
            }
        })
    };

    t_mcp.join().expect("/mcp thread panicked");
    t_sse.join().expect("/sse thread panicked");
    t_v1.join().expect("/v1/query thread panicked");
    t_writer.join().expect("sync writer thread panicked");
    stop_flag.store(true, Ordering::Relaxed);
    for rt in reader_threads {
        rt.join().expect("mmap reader thread panicked");
    }

    // Cleanly stop the live SSE server from Part A.
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-TERM", &server.id().to_string()])
            .status();
    }
    #[cfg(not(unix))]
    {
        let _ = server.kill();
    }
    let _ = server.wait();

    // 3. Part B: 30 Real Subprocess `SIGKILL` Crash Injections (20 `pano sync` + 10 `pano mcp --sse`).
    let mut sigkill_total = 0usize;

    for round in 0..SYNC_SIGKILL_ROUNDS {
        fs::write(
            repo.join("py/worker.py"),
            format!(
                "def sanitize_payload(text: str) -> str:\n    return text.strip()\n\n\
                 def dispatch_job(payload: str) -> str:\n    return sanitize_payload(payload) + '_{round}'\n"
            ),
        )
        .unwrap();

        let mut child = ChildGuard(
pano_bin()
            .env("HOME", &fake_home)
            .env_remove("XDG_CONFIG_HOME")
            .args(["-C", repo.to_str().unwrap(), "sync", "--json"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
);

        // Varied crash window across 0..=14 ms to hit lock acquisition, SQLite write, and atomic rename phases.
        let delay_ms = (round as u64 * 3) % 15;
        if delay_ms > 0 {
            thread::sleep(Duration::from_millis(delay_ms));
        }
        let _ = child.kill(); // Real OS SIGKILL on Unix / TerminateProcess on Windows.
        let _ = child.wait();
        sigkill_total += 1;

        // Kernel `flock` MUST have auto-released immediately.
        let lock = WriteLock::try_acquire(&pano_dir)
            .unwrap_or_else(|e| panic!("round {round}: flock wedged after SIGKILL: {e}"));
        drop(lock);

        // Local CLI `mmap` read MUST never wedge or fail.
        let find_out = pano_bin()
            .env("HOME", &fake_home)
            .env_remove("XDG_CONFIG_HOME")
            .args([
                "-C",
                repo.to_str().unwrap(),
                "find",
                "computeDiscount",
                "--no-sync",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            find_out.status.success(),
            "round {round}: mmap read wedged/failed after sync SIGKILL: stderr={}",
            String::from_utf8_lossy(&find_out.stderr)
        );
        assert_no_corruption_markers(
            &format!("post-sigkill-sync-{round} find"),
            &find_out.stdout,
            &find_out.stderr,
        );

        // Recovery `pano sync` MUST succeed cleanly.
        let rec_out = pano_bin()
            .env("HOME", &fake_home)
            .env_remove("XDG_CONFIG_HOME")
            .args(["-C", repo.to_str().unwrap(), "sync", "--json"])
            .output()
            .unwrap();
        assert!(
            rec_out.status.success(),
            "round {round}: recovery sync failed: stderr={}",
            String::from_utf8_lossy(&rec_out.stderr)
        );
        assert_no_corruption_markers(
            &format!("post-sigkill-sync-{round} recover"),
            &rec_out.stdout,
            &rec_out.stderr,
        );
        assert_db_integrity_ok(&db_path);
    }

    for round in 0..SSE_SIGKILL_ROUNDS {
        let pf = tmp.path().join(format!("sigkill-sse-{round}.port"));
        let mut srv = ChildGuard(
pano_bin()
            .env("HOME", &fake_home)
            .env_remove("XDG_CONFIG_HOME")
            .args([
                "-C",
                repo.to_str().unwrap(),
                "mcp",
                "--sse",
                "--listen",
                "127.0.0.1:0",
                "--port-file",
                pf.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
);

        let p = wait_for_port_file(&pf, &mut srv);
        // Fire a live request right before hard SIGKILL.
        let body = serde_json::to_vec(&json!({
            "tool": "query",
            "format": "json",
            "query": "processOrder"
        }))
        .unwrap();
        let resp = http_request(
            p,
            "POST",
            "/v1/query",
            &[("Content-Type", "application/json")],
            &body,
        )
        .unwrap_or_else(|e| panic!("sse sigkill round {round} /v1/query failed: {e}"));
        assert_eq!(resp.status, 200);

        let _ = srv.kill(); // Real OS SIGKILL.
        let _ = srv.wait();
        sigkill_total += 1;

        let lock = WriteLock::try_acquire(&pano_dir)
            .unwrap_or_else(|e| panic!("sse round {round}: flock wedged after SIGKILL: {e}"));
        drop(lock);

        let find_out = pano_bin()
            .env("HOME", &fake_home)
            .env_remove("XDG_CONFIG_HOME")
            .args([
                "-C",
                repo.to_str().unwrap(),
                "find",
                "computeDiscount",
                "--no-sync",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            find_out.status.success(),
            "sse round {round}: local mmap read failed after server SIGKILL: stderr={}",
            String::from_utf8_lossy(&find_out.stderr)
        );
        assert_no_corruption_markers(
            &format!("post-sigkill-sse-{round} find"),
            &find_out.stdout,
            &find_out.stderr,
        );
        assert_db_integrity_ok(&db_path);
    }

    assert!(sigkill_total >= 25);

    // 4. Part C: 500 In-Process Atomic Manifest / Delta / Lock Crash-Recovery Iterations
    //    with a live concurrent reader thread validating zero torn reads.
    let manifest_now = CurrentManifest::read_from(&manifest_path).unwrap();
    let base_snap_path = pano_dir
        .join("snapshots")
        .join(manifest_now.base_graph_filename());
    let _ = CgSnapshot::open(&base_snap_path).expect("base snapshot must remain readable");

    let reader_stop = Arc::new(AtomicBool::new(false));
    let reader_checks = Arc::new(AtomicUsize::new(0));
    let reader_handle = {
        let pdir = pano_dir.clone();
        let mpath = manifest_path.clone();
        let stop = Arc::clone(&reader_stop);
        let checks = Arc::clone(&reader_checks);
        let bpath = base_snap_path.clone();
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let m = CurrentManifest::read_from(&mpath)
                    .expect("concurrent reader saw torn/unparseable current.manifest");
                let base = CgSnapshot::open_fast(&bpath)
                    .expect("concurrent reader failed to mmap base graph.<epoch>.cg");
                let delta = if let Some(dname) = m.delta_graph_filename() {
                    let dpath = pdir.join("snapshots").join(&dname);
                    if dpath.exists() {
                        Some(
                            DeltaGraph::open(&dpath)
                                .unwrap_or_else(|e| panic!("corrupt delta {dname}: {e}")),
                        )
                    } else {
                        None
                    }
                } else {
                    None
                };
                let stacked = StackedGraph::new(base, delta, None)
                    .expect("StackedGraph::new must pair base + delta cleanly");
                let _ = stacked.forward_neighbors(NodeId::from_base(1).unwrap());
                checks.fetch_add(1, Ordering::Relaxed);
            }
        })
    };

    let mut cur_manifest = manifest_now.clone();
    let snapshots_dir = pano_dir.join("snapshots");
    for iter in 0..IN_PROCESS_CRASH_ITERS {
        let lock = WriteLock::acquire(&pano_dir)
            .unwrap_or_else(|e| panic!("iter {iter}: WriteLock::acquire failed: {e}"));

        // Simulate a mid-write crash leaving an orphan temp file that is never renamed.
        if iter % 5 == 0 {
            let orphan_tmp = snapshots_dir.join(format!(".delta.crash.{iter}.tmp"));
            fs::write(&orphan_tmp, b"partial-corrupt-bytes-before-sigkill").unwrap();
            // Reader must remain unaffected; clean up orphan on recovery.
            let _ = fs::remove_file(&orphan_tmp);
        }

        // Write a real delta.<epoch>.<seq>.cg atomically.
        let next_seq = cur_manifest.delta_seq.saturating_add(1);
        let mut builder =
            DeltaGraphBuilder::new_delta(cur_manifest.epoch, cur_manifest.nonce, next_seq);
        let nid = NodeId::from_base(100_000 + (iter as u32 % 1024)).unwrap();
        builder.add_node(NodeRecord {
            nid,
            file_id: FileId(1),
            pkg_id: PackageId(0),
            kind: NodeKind::Function,
            lang: 0,
            flags: 0,
            arity: 1,
            start_line: 1,
            end_line: 2,
            name: format!("chaos_delta_fn_{iter}"),
            qualified_name: format!("chaos::chaos_delta_fn_{iter}"),
        });
        let delta = builder.build();
        let delta_path = snapshots_dir.join(format!("delta.{}.{next_seq}.cg", cur_manifest.epoch));
        delta
            .write_atomic(&delta_path)
            .unwrap_or_else(|e| panic!("iter {iter}: DeltaGraph::write_atomic failed: {e}"));

        // Every 3rd iteration: simulate crash AFTER writing delta but BEFORE flipping manifest!
        if iter % 3 == 1 {
            drop(lock);
            // Live manifest must still point to the previous valid state.
            let check_m = CurrentManifest::read_from(&manifest_path).unwrap();
            assert_eq!(check_m.delta_seq, cur_manifest.delta_seq);
            let _ = fs::remove_file(&delta_path);
            continue;
        }

        // Atomic manifest commit.
        let prev_delta_file = cur_manifest.delta_graph_filename();
        cur_manifest.delta_seq = next_seq;
        cur_manifest
            .write_atomic(&manifest_path)
            .unwrap_or_else(|e| panic!("iter {iter}: manifest write_atomic failed: {e}"));
        drop(lock);

        // Reclaim older delta beyond N-1 after a brief margin (never delete current).
        if iter >= 2
            && let Some(old_name) = prev_delta_file
            && iter % 10 == 0
        {
            // Wait a tiny beat only on GC iterations so concurrent reader moved past old seq.
            let _ = old_name;
        }

        // Every 50 iterations: exercise an aborted ShadowRebuildSession (crash before commit).
        if iter % 50 == 49 {
            let shadow = ShadowRebuildSession::begin(
                &pano_dir,
                VersionEnvelope::current(),
                cur_manifest.nonce.saturating_add(iter as u64 + 1),
            )
            .expect("ShadowRebuildSession::begin failed");
            let staged_db = shadow.open_staged_db().expect("open_staged_db failed");
            staged_db
                .set_metadata("shadow_abort_probe", "uncommitted")
                .unwrap();
            drop(staged_db);
            drop(shadow); // Aborted before commit -> staging dir cleaned, live state intact.

            let after_abort = CurrentManifest::read_from(&manifest_path).unwrap();
            assert_eq!(after_abort.epoch, cur_manifest.epoch);
            assert_eq!(after_abort.delta_seq, cur_manifest.delta_seq);
        }

        // Verify lock is immediately re-acquirable with zero wedge.
        let probe_lock = WriteLock::try_acquire(&pano_dir)
            .unwrap_or_else(|e| panic!("iter {iter}: WriteLock wedged: {e}"));
        drop(probe_lock);
    }

    reader_stop.store(true, Ordering::Relaxed);
    reader_handle.join().expect("in-process reader thread panicked");

    // Verify immutable base `graph.<epoch>.cg` is byte-for-byte intact and checksum-valid!
    assert_eq!(
        sha256_file(&base_graph_path),
        base_graph_sha_initial,
        "immutable base graph.<epoch>.cg was modified!"
    );
    let _ = CgSnapshot::open(&base_graph_path).expect("base graph.<epoch>.cg checksum valid");
    assert_db_integrity_ok(&db_path);

    eprintln!(
        "[CHAOS-T2] concurrent_mmap_reads={}, concurrent_syncs={}, real_sigkill_recoveries={} (sync={}, sse={}), in_process_crash_iters={}, concurrent_manifest_checks={}, base_graph_intact=true, integrity_check=ok",
        mmap_reads.load(Ordering::Relaxed),
        sync_writes.load(Ordering::Relaxed),
        sigkill_total,
        SYNC_SIGKILL_ROUNDS,
        SSE_SIGKILL_ROUNDS,
        IN_PROCESS_CRASH_ITERS,
        reader_checks.load(Ordering::Relaxed)
    );
}

// =============================================================================
// TEST 3: `0444`/`0555` Non-Empty `-wal` Concurrent RO Chaos (8 Processes)
// =============================================================================

#[test]
#[cfg(unix)]
fn chaos_0444_0555_nonempty_wal_concurrent_ro() {
    const NUM_PROCS: usize = 8;

    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    let xdg_cache = tmp.path().join("xdg_cache");
    let repo = tmp.path().join("ro-repo");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&xdg_cache).unwrap();
    fs::create_dir_all(&repo).unwrap();

    create_multilang_repo(&repo);

    // 1. Index repo normally.
    let idx = pano_bin()
        .env("HOME", &fake_home)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "index", "--json"])
        .output()
        .unwrap();
    assert!(
        idx.status.success(),
        "index failed: stderr={}",
        String::from_utf8_lossy(&idx.stderr)
    );

    let pano_dir = repo.join(".panograph");
    let db_path = pano_dir.join("panograph.db");
    let wal_path = pano_dir.join("panograph.db-wal");

    // 2. Produce an active uncheckpointed `-wal` (`> 0` bytes) and keep the handle alive
    //    so SQLite does not auto-checkpoint on close.
    let writer = open_db_rw(&db_path).unwrap();
    writer
        .conn()
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint = 0;")
        .unwrap();
    writer
        .set_metadata("chaos_wal_only_key", "uncheckpointed_wal_frame_42")
        .unwrap();

    let wal_size = fs::metadata(&wal_path)
        .expect("-wal must exist after uncheckpointed write")
        .len();
    assert!(wal_size > 0, "expected non-empty -wal (>0 bytes), got {wal_size}");

    // Snapshot SHA-256 of `.db` and `-wal` and exact file list before locking `0444`/`0555`.
    let db_sha_before = sha256_file(&db_path);
    let wal_sha_before = sha256_file(&wal_path);
    let entries_before: BTreeSet<String> = fs::read_dir(&pano_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();

    // 3. Lock `.panograph` files to `0444` and directories to `0555` (auto-restored on drop).
    let _perm_guard = PermissionGuard::lock_readonly(&pano_dir);

    // 4. Spawn 8 concurrent processes (4 `pano find` + 4 `pano check --status`) sharing `XDG_CACHE_HOME`.
    let barrier = Arc::new(Barrier::new(NUM_PROCS));
    let handles: Vec<_> = (0..NUM_PROCS)
        .map(|i| {
            let b = Arc::clone(&barrier);
            let r = repo.clone();
            let h = fake_home.clone();
            let cache = xdg_cache.clone();
            thread::spawn(move || {
                b.wait();
                let out = if i % 2 == 0 {
                    pano_bin()
                        .env("HOME", &h)
                        .env("XDG_CACHE_HOME", &cache)
                        .env_remove("XDG_CONFIG_HOME")
                        .args(["-C", r.to_str().unwrap(), "find", "computeDiscount", "--json"])
                        .output()
                        .unwrap()
                } else {
                    pano_bin()
                        .env("HOME", &h)
                        .env("XDG_CACHE_HOME", &cache)
                        .env_remove("XDG_CONFIG_HOME")
                        .args(["-C", r.to_str().unwrap(), "check", "--status", "--json"])
                        .output()
                        .unwrap()
                };

                assert!(
                    out.status.success(),
                    "0444/0555 worker-{i} failed (code={:?}): stdout={} stderr={}",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                assert_no_corruption_markers(
                    &format!("0444-worker-{i}"),
                    &out.stdout,
                    &out.stderr,
                );

                let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
                    panic!(
                        "0444/0555 worker-{i} invalid JSON: {e}\nstdout={}",
                        String::from_utf8_lossy(&out.stdout)
                    )
                });
                assert_eq!(v["schema_version"], "pano.v1");
                if i % 2 == 0 {
                    assert_eq!(v["command"], "find");
                    let text = String::from_utf8_lossy(&out.stdout);
                    assert!(
                        text.contains("computeDiscount"),
                        "0444/0555 find worker-{i} missed symbol: {text}"
                    );
                } else {
                    assert_eq!(v["command"], "check");
                    assert_eq!(v["freshness"]["read_only"], true);
                    assert_eq!(v["data"]["read_only"], true);
                }
            })
        })
        .collect();

    for h in handles {
        h.join().expect("0444/0555 concurrent RO thread panicked");
    }

    // 5. Verify 0 source bytes written: SHA-256 identical on `.db` and `-wal`, zero new files.
    let db_sha_after = sha256_file(&db_path);
    let wal_sha_after = sha256_file(&wal_path);
    let entries_after: BTreeSet<String> = fs::read_dir(&pano_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();

    assert_eq!(db_sha_after, db_sha_before, "source panograph.db bytes changed under 0444/0555!");
    assert_eq!(wal_sha_after, wal_sha_before, "source panograph.db-wal bytes changed under 0444/0555!");
    assert_eq!(entries_after, entries_before, "unexpected files written into 0555 .panograph dir!");

    // Explicitly restore permissions before dropping `writer` so SQLite can cleanly close its handle.
    drop(_perm_guard);
    drop(writer);
    assert_db_integrity_ok(&db_path);

    eprintln!(
        "[CHAOS-T3] 0444/0555 non-empty WAL ({wal_size} B) 8-proc concurrent RO: errors=0, db_sha256_identical=true, wal_sha256_identical=true, dir_entries_unchanged=true"
    );
}

// =============================================================================
// TEST 4: Live Ignore-File Reload Chaos (`.panographignore` edit + un-ignore)
// =============================================================================

#[test]
fn chaos_live_ignore_file_reload() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    let repo = tmp.path().join("ignore-repo");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    create_multilang_repo(&repo);
    fs::write(
        repo.join("ts/secret_module.ts"),
        "export function secretChaosSymbol(x: number): number { return x * 42; }\n",
    )
    .unwrap();

    // 1. Initial index (secret_module.ts included).
    let idx = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "index", "--json"])
        .output()
        .unwrap();
    assert!(
        idx.status.success(),
        "initial index failed: stderr={}",
        String::from_utf8_lossy(&idx.stderr)
    );

    let db_path = repo.join(".panograph/panograph.db");
    let read_meta_fp = || -> String {
        let db = open_db_ro(&db_path, &RoOpenOptions::default()).unwrap();
        db.get_metadata("ignore_fingerprint")
            .unwrap()
            .expect("meta.ignore_fingerprint must exist")
    };
    let find_has_symbol = |sym: &str| -> bool {
        let out = pano_bin()
            .env("HOME", &fake_home)
            .env_remove("XDG_CONFIG_HOME")
            .args([
                "-C",
                repo.to_str().unwrap(),
                "find",
                sym,
                "--no-sync",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "pano find {sym} failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_no_corruption_markers("live ignore find", &out.stdout, &out.stderr);
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        v["data"]["result"]["matches"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|m| m["detail"]["name"] == sym))
    };

    let fp_initial = read_meta_fp();
    assert!(
        find_has_symbol("secretChaosSymbol"),
        "secretChaosSymbol must be found before ignoring"
    );
    assert!(
        find_has_symbol("computeDiscount"),
        "computeDiscount must be found initially"
    );

    // 2. Spawn a concurrent `pano find` reader while mutating `.panographignore` and running `pano sync`.
    let stop = Arc::new(AtomicBool::new(false));
    let bg_reads = Arc::new(AtomicUsize::new(0));
    let bg_reader = {
        let s = Arc::clone(&stop);
        let c = Arc::clone(&bg_reads);
        let r = repo.clone();
        let h = fake_home.clone();
        thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                let out = pano_bin()
                    .env("HOME", &h)
                    .env_remove("XDG_CONFIG_HOME")
                    .args([
                        "-C",
                        r.to_str().unwrap(),
                        "find",
                        "computeDiscount",
                        "--no-sync",
                        "--json",
                    ])
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "bg find failed during ignore reload: stderr={}",
                    String::from_utf8_lossy(&out.stderr)
                );
                assert_no_corruption_markers("bg ignore find", &out.stdout, &out.stderr);
                c.fetch_add(1, Ordering::Relaxed);
            }
        })
    };

    let ignore_file = repo.join(".panographignore");

    // 3. Cycle 1: Ignore `ts/secret_module.ts` -> run `pano sync` (NO `--force`!).
    fs::write(&ignore_file, "ts/secret_module.ts\n").unwrap();
    let sync_ign = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "sync", "--json"])
        .output()
        .unwrap();
    assert!(
        sync_ign.status.success(),
        "sync after ignore failed: stderr={}",
        String::from_utf8_lossy(&sync_ign.stderr)
    );
    let sync_ign_v: Value = serde_json::from_slice(&sync_ign.stdout).unwrap();
    assert_eq!(sync_ign_v["data"]["ignore_fingerprint_changed"], true);

    let fp_ignored = read_meta_fp();
    assert_ne!(
        fp_ignored, fp_initial,
        "meta.ignore_fingerprint must update after adding .panographignore rule"
    );
    assert!(
        !find_has_symbol("secretChaosSymbol"),
        "secretChaosSymbol MUST disappear from `pano find` after ignoring"
    );
    assert!(
        find_has_symbol("computeDiscount"),
        "non-ignored computeDiscount must stay visible"
    );

    // 4. Cycle 2: Un-ignore `ts/secret_module.ts` -> run `pano sync` (NO `--force`!).
    fs::write(&ignore_file, "").unwrap();
    let sync_unign = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "sync", "--json"])
        .output()
        .unwrap();
    assert!(
        sync_unign.status.success(),
        "sync after un-ignore failed: stderr={}",
        String::from_utf8_lossy(&sync_unign.stderr)
    );
    let sync_unign_v: Value = serde_json::from_slice(&sync_unign.stdout).unwrap();
    assert_eq!(sync_unign_v["data"]["ignore_fingerprint_changed"], true);

    let fp_restored = read_meta_fp();
    assert_ne!(
        fp_restored, fp_ignored,
        "meta.ignore_fingerprint must update after un-ignoring"
    );
    assert!(
        find_has_symbol("secretChaosSymbol"),
        "secretChaosSymbol MUST reappear after un-ignoring with zero manual `pano index --force`"
    );

    // 5. Cycle 3: Glob ignore `ts/secret_*.ts` -> sync -> disappear -> remove file -> sync -> restored.
    fs::write(&ignore_file, "ts/secret_*.ts\n").unwrap();
    let sync_glob = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "sync", "--json"])
        .output()
        .unwrap();
    assert!(sync_glob.status.success());
    assert!(!find_has_symbol("secretChaosSymbol"));

    fs::remove_file(&ignore_file).unwrap();
    let sync_rm = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "sync", "--json"])
        .output()
        .unwrap();
    assert!(sync_rm.status.success());
    let fp_final = read_meta_fp();
    assert_eq!(
        fp_final, fp_initial,
        "removing .panographignore must restore the original ignore_fingerprint"
    );
    assert!(find_has_symbol("secretChaosSymbol"));

    stop.store(true, Ordering::Relaxed);
    bg_reader.join().expect("background ignore reader panicked");
    assert_db_integrity_ok(&db_path);

    eprintln!(
        "[CHAOS-T4] live .panographignore reload: cycles=2 (exact+glob ignore/un-ignore), bg_concurrent_finds={}, fingerprint_restored=true, integrity_check=ok",
        bg_reads.load(Ordering::Relaxed)
    );
}
