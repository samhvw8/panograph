//! Zero-burn SSD-safe local usage telemetry storage, RAM batcher, and analyzer (`pano-storage::telemetry`).
//!
//! Hardware SSD-safety invariants:
//! 1. Zero SQLite writes and zero `fsync` / `sync_all` / `sync_data` syscalls.
//! 2. Single POSIX atomic `O_APPEND | O_CREAT | O_WRONLY` `write(2)` per CLI/hook event
//!    (or per batched MCP flush), relying on OS page-cache write coalescing.
//! 3. `O(1)` zero-copy 2-file ring rotation (`usage.jsonl` -> `usage.prev.jsonl`) via `rename`
//!    whenever active size reaches `max_bytes` (hard `<= 2 * max_bytes` total disk cap).
//! 4. Failure-safe: any I/O error is silently ignored and never fails a CLI, MCP, or hook call.

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pano_core::{TelemetryConfig, TelemetryEvent};
use serde::Serialize;

/// Active append-only telemetry file name.
pub const USAGE_LOG_FILE: &str = "usage.jsonl";

/// Rotated previous telemetry file name (`O(1)` rename target).
pub const USAGE_PREV_FILE: &str = "usage.prev.jsonl";

/// Maximum in-memory batch buffer size before an early flush (32 KiB).
const MAX_BATCH_BUFFER_BYTES: usize = 32 * 1024;

/// Return current Unix epoch timestamp in seconds.
#[must_use]
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Check `PANO_TELEMETRY` environment kill switch (`0`/`off`/`false`/`no` disables immediately).
#[must_use]
pub fn env_telemetry_enabled_override() -> Option<bool> {
    let raw = env::var("PANO_TELEMETRY").ok()?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "off" | "false" | "no" => Some(false),
        "1" | "on" | "true" | "yes" => Some(true),
        _ => None,
    }
}

/// Resolve the local telemetry directory (`PANO_TELEMETRY_DIR` > `XDG_STATE_HOME/panograph` > `~/.local/state/panograph`).
#[must_use]
pub fn resolve_telemetry_dir() -> Option<PathBuf> {
    if let Some(override_dir) = env::var_os("PANO_TELEMETRY_DIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(override_dir));
    }
    if let Some(xdg) = env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("panograph"));
    }
    env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|h| PathBuf::from(h).join(".local").join("state").join("panograph"))
}

/// Resolve whether telemetry is effectively enabled given `cfg` and `PANO_TELEMETRY`.
#[must_use]
pub fn is_telemetry_enabled(cfg: &TelemetryConfig) -> bool {
    match env_telemetry_enabled_override() {
        Some(v) => v,
        None => cfg.enabled,
    }
}

/// Ensure telemetry directory exists with `0700` permissions on Unix.
fn ensure_telemetry_dir(dir: &Path) -> std::io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

/// Open `usage.jsonl` with POSIX `O_APPEND | O_CREAT | O_WRONLY` (`0600` on Unix).
fn open_append_log(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Append raw JSONL bytes using one POSIX `O_APPEND` write and `O(1)` 2-file ring rotation.
///
/// Never invokes `fsync`, `sync_all`, or `sync_data`. Silently ignores all I/O errors.
pub fn append_telemetry_bytes(dir: &Path, max_bytes: u64, payload: &[u8]) {
    if payload.is_empty() {
        return;
    }
    let cap = max_bytes.max(1024);
    if ensure_telemetry_dir(dir).is_err() {
        return;
    }

    let active_path = dir.join(USAGE_LOG_FILE);
    let prev_path = dir.join(USAGE_PREV_FILE);

    let Ok(mut file) = open_append_log(&active_path) else {
        return;
    };

    // O(1) rotation check via fstat on the already-open file descriptor.
    let current_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    if current_len >= cap {
        drop(file);
        let _ = fs::rename(&active_path, &prev_path);
        file = match open_append_log(&active_path) {
            Ok(f) => f,
            Err(_) => return,
        };
    }

    let _ = file.write_all(payload);
}

/// Serialize one [`TelemetryEvent`] into a newline-terminated JSONL byte buffer.
#[must_use]
pub fn serialize_event_line(ev: &TelemetryEvent) -> Option<Vec<u8>> {
    let mut line = serde_json::to_vec(ev).ok()?;
    line.push(b'\n');
    Some(line)
}

/// Record one synchronous CLI or hook event immediately via a single POSIX `O_APPEND` write.
///
/// Does nothing (zero filesystem calls) when telemetry is disabled.
pub fn record_event_direct(cfg: &TelemetryConfig, ev: &TelemetryEvent) {
    if !is_telemetry_enabled(cfg) {
        return;
    }
    let Some(dir) = resolve_telemetry_dir() else {
        return;
    };
    let Some(line) = serialize_event_line(ev) else {
        return;
    };
    append_telemetry_bytes(&dir, cfg.max_bytes, &line);
}

/// Record one event into an explicit directory (primarily for isolated tests).
pub fn record_event_to_dir(dir: &Path, cfg: &TelemetryConfig, ev: &TelemetryEvent) {
    if !is_telemetry_enabled(cfg) {
        return;
    }
    let Some(line) = serialize_event_line(ev) else {
        return;
    };
    append_telemetry_bytes(dir, cfg.max_bytes, &line);
}

struct BatchInner {
    buf: Vec<u8>,
    last_flush: Instant,
}

/// In-memory RAM telemetry batcher for long-lived `pano mcp` and `pano daemon` processes.
///
/// Buffers JSONL lines in RAM and flushes at most once every `flush_interval_secs` (60 s default)
/// plus once on graceful shutdown (`Drop`). Performs zero syscalls when buffer is empty.
pub struct TelemetryBatcher {
    cfg: TelemetryConfig,
    dir: Option<PathBuf>,
    inner: Mutex<BatchInner>,
}

impl TelemetryBatcher {
    /// Create a batcher using the resolved default telemetry directory.
    #[must_use]
    pub fn new(cfg: TelemetryConfig) -> Self {
        Self::with_dir(cfg, resolve_telemetry_dir())
    }

    /// Create a batcher targeting an explicit directory.
    #[must_use]
    pub fn with_dir(cfg: TelemetryConfig, dir: Option<PathBuf>) -> Self {
        Self {
            cfg,
            dir,
            inner: Mutex::new(BatchInner {
                buf: Vec::new(),
                last_flush: Instant::now(),
            }),
        }
    }

    /// Access the batcher's telemetry config.
    #[must_use]
    pub fn config(&self) -> &TelemetryConfig {
        &self.cfg
    }

    /// Buffer one event in RAM; flushes only if `flush_interval_secs` elapsed or buffer >= 32 KiB.
    pub fn record(&self, ev: &TelemetryEvent) {
        if !is_telemetry_enabled(&self.cfg) || self.dir.is_none() {
            return;
        }
        let Some(line) = serialize_event_line(ev) else {
            return;
        };
        let to_write = {
            let Ok(mut guard) = self.inner.lock() else {
                return;
            };
            guard.buf.extend_from_slice(&line);
            let interval = Duration::from_secs(self.cfg.flush_interval_secs.max(1));
            if guard.buf.len() >= MAX_BATCH_BUFFER_BYTES || guard.last_flush.elapsed() >= interval {
                guard.last_flush = Instant::now();
                Some(std::mem::take(&mut guard.buf))
            } else {
                None
            }
        };
        if let (Some(bytes), Some(dir)) = (to_write, &self.dir) {
            append_telemetry_bytes(dir, self.cfg.max_bytes, &bytes);
        }
    }

    /// Flush buffered events only if non-empty and `flush_interval_secs` has elapsed.
    pub fn flush_if_due(&self) {
        if !is_telemetry_enabled(&self.cfg) {
            return;
        }
        let to_write = {
            let Ok(mut guard) = self.inner.lock() else {
                return;
            };
            let interval = Duration::from_secs(self.cfg.flush_interval_secs.max(1));
            if guard.buf.is_empty() || guard.last_flush.elapsed() < interval {
                return;
            }
            guard.last_flush = Instant::now();
            std::mem::take(&mut guard.buf)
        };
        if let Some(dir) = &self.dir {
            append_telemetry_bytes(dir, self.cfg.max_bytes, &to_write);
        }
    }

    /// Unconditionally flush all buffered events in a single `write_all` syscall.
    pub fn flush(&self) {
        let to_write = {
            let Ok(mut guard) = self.inner.lock() else {
                return;
            };
            if guard.buf.is_empty() {
                return;
            }
            guard.last_flush = Instant::now();
            std::mem::take(&mut guard.buf)
        };
        if let Some(dir) = &self.dir {
            append_telemetry_bytes(dir, self.cfg.max_bytes, &to_write);
        }
    }
}

impl Drop for TelemetryBatcher {
    fn drop(&mut self) {
        self.flush();
    }
}

/// Per-operation summary row returned by [`analyze_telemetry`].
#[derive(Debug, Clone, Serialize)]
pub struct OpStats {
    pub count: usize,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub zero_hits: usize,
    pub total_bytes: u64,
}

/// Aggregated zero-hit query diagnostic entry.
#[derive(Debug, Clone, Serialize)]
pub struct ZeroHitEntry {
    pub query: String,
    pub count: usize,
    pub op: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_repo: Option<String>,
}

/// Complete read-only analysis of `usage.prev.jsonl` + `usage.jsonl`.
#[derive(Debug, Clone, Serialize)]
pub struct TelemetrySummary {
    pub dir: String,
    pub total_events: usize,
    pub by_src: BTreeMap<String, usize>,
    pub by_op: BTreeMap<String, OpStats>,
    pub overall_p50_ms: f64,
    pub overall_p95_ms: f64,
    pub zero_hit_events: usize,
    pub top_zero_hits: Vec<ZeroHitEntry>,
    pub hook_steer_events: usize,
    pub mcp_events: usize,
    pub hook_to_mcp_ratio: f64,
    pub seen_bodies_saved: usize,
    pub active_bytes: u64,
    pub prev_bytes: u64,
    pub total_disk_bytes: u64,
    pub max_total_bytes: u64,
    pub est_kib_per_day: f64,
}

/// Read all valid events from `usage.prev.jsonl` + `usage.jsonl` (never modifying files).
#[must_use]
pub fn read_telemetry_events(dir: &Path) -> Vec<TelemetryEvent> {
    let mut events = Vec::new();
    for name in [USAGE_PREV_FILE, USAGE_LOG_FILE] {
        let path = dir.join(name);
        let Ok(file) = fs::File::open(&path) else {
            continue;
        };
        let reader = BufReader::new(file);
        for line in reader.lines().map_while(std::result::Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(ev) = serde_json::from_str::<TelemetryEvent>(trimmed) {
                events.push(ev);
            }
        }
    }
    events
}

/// Compute disk usage (`active_bytes`, `prev_bytes`) of telemetry files in `dir`.
#[must_use]
pub fn telemetry_disk_bytes(dir: &Path) -> (u64, u64) {
    let active = fs::metadata(dir.join(USAGE_LOG_FILE))
        .map(|m| m.len())
        .unwrap_or(0);
    let prev = fs::metadata(dir.join(USAGE_PREV_FILE))
        .map(|m| m.len())
        .unwrap_or(0);
    (active, prev)
}

/// Remove `usage.jsonl` and `usage.prev.jsonl` from `dir`.
pub fn clear_telemetry_files(dir: &Path) -> std::io::Result<usize> {
    let mut removed = 0usize;
    for name in [USAGE_LOG_FILE, USAGE_PREV_FILE] {
        let path = dir.join(name);
        if path.exists() {
            fs::remove_file(&path)?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Aggregate local telemetry logs into a [`TelemetrySummary`].
#[must_use]
pub fn analyze_telemetry(dir: &Path, max_bytes: u64, zero_hit_limit: usize) -> TelemetrySummary {
    let events = read_telemetry_events(dir);
    let (active_bytes, prev_bytes) = telemetry_disk_bytes(dir);
    let total_disk_bytes = active_bytes.saturating_add(prev_bytes);

    let mut by_src: BTreeMap<String, usize> = BTreeMap::new();
    let mut op_latencies: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    let mut op_zero_hits: BTreeMap<String, usize> = BTreeMap::new();
    let mut op_bytes: BTreeMap<String, u64> = BTreeMap::new();
    let mut all_latencies: Vec<f64> = Vec::with_capacity(events.len());
    let mut zero_hit_map: BTreeMap<(String, String), (usize, Option<String>)> = BTreeMap::new();

    let mut zero_hit_events = 0usize;
    let mut hook_steer_events = 0usize;
    let mut mcp_events = 0usize;
    let mut seen_bodies_saved = 0usize;
    let mut min_ts = u64::MAX;
    let mut max_ts = 0u64;

    for ev in &events {
        *by_src.entry(ev.src.clone()).or_insert(0) += 1;
        op_latencies.entry(ev.op.clone()).or_default().push(ev.ms);
        *op_bytes.entry(ev.op.clone()).or_insert(0) += ev.bytes as u64;
        all_latencies.push(ev.ms);

        if ev.hits == Some(0) {
            zero_hit_events += 1;
            *op_zero_hits.entry(ev.op.clone()).or_insert(0) += 1;
            if let Some(q) = &ev.q
                && !q.is_empty()
            {
                let entry = zero_hit_map
                    .entry((ev.op.clone(), q.clone()))
                    .or_insert((0, None));
                entry.0 += 1;
                if ev.repo.is_some() {
                    entry.1 = ev.repo.clone();
                }
            }
        }
        if ev.src == "hook" {
            hook_steer_events += 1;
        } else if ev.src == "mcp" {
            mcp_events += 1;
        }
        seen_bodies_saved = seen_bodies_saved.saturating_add(ev.seen_saved);
        if ev.ts > 0 {
            min_ts = min_ts.min(ev.ts);
            max_ts = max_ts.max(ev.ts);
        }
    }

    let mut by_op = BTreeMap::new();
    for (op, mut lats) in op_latencies {
        let count = lats.len();
        let (p50_ms, p95_ms) = percentiles(&mut lats);
        by_op.insert(
            op.clone(),
            OpStats {
                count,
                p50_ms,
                p95_ms,
                zero_hits: op_zero_hits.get(&op).copied().unwrap_or(0),
                total_bytes: op_bytes.get(&op).copied().unwrap_or(0),
            },
        );
    }

    let (overall_p50_ms, overall_p95_ms) = percentiles(&mut all_latencies);
    let mut top_zero_hits: Vec<ZeroHitEntry> = zero_hit_map
        .into_iter()
        .map(|((op, query), (count, last_repo))| ZeroHitEntry {
            query,
            count,
            op,
            last_repo,
        })
        .collect();
    top_zero_hits.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.query.cmp(&b.query)));
    top_zero_hits.truncate(zero_hit_limit.max(1));

    let hook_to_mcp_ratio = if mcp_events > 0 {
        TelemetryEvent::round_ms(hook_steer_events as f64 / mcp_events as f64)
    } else {
        0.0
    };

    let span_secs = if max_ts > min_ts {
        (max_ts - min_ts).max(86_400) as f64
    } else {
        86_400.0
    };
    let est_kib_per_day = if total_disk_bytes == 0 {
        0.0
    } else {
        TelemetryEvent::round_ms((total_disk_bytes as f64 / 1024.0) * (86_400.0 / span_secs))
    };

    TelemetrySummary {
        dir: dir.display().to_string(),
        total_events: events.len(),
        by_src,
        by_op,
        overall_p50_ms,
        overall_p95_ms,
        zero_hit_events,
        top_zero_hits,
        hook_steer_events,
        mcp_events,
        hook_to_mcp_ratio,
        seen_bodies_saved,
        active_bytes,
        prev_bytes,
        total_disk_bytes,
        max_total_bytes: max_bytes.saturating_mul(2),
        est_kib_per_day,
    }
}

fn percentiles(vals: &mut [f64]) -> (f64, f64) {
    if vals.is_empty() {
        return (0.0, 0.0);
    }
    vals.sort_by(|a, b| a.total_cmp(b));
    let n = vals.len();
    let p50 = vals[(n - 1) / 2];
    let p95 = vals[((n - 1) * 95) / 100];
    (
        TelemetryEvent::round_ms(p50),
        TelemetryEvent::round_ms(p95),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use pano_core::TELEMETRY_SCHEMA_VERSION;
    use tempfile::TempDir;

    fn sample_event(op: &str, hits: Option<usize>, q: Option<&str>) -> TelemetryEvent {
        TelemetryEvent {
            ts: now_unix_secs(),
            v: TELEMETRY_SCHEMA_VERSION,
            src: "cli".to_string(),
            op: op.to_string(),
            harness: None,
            repo: Some("deadbeef:demo".to_string()),
            ms: 4.25,
            fresh: Some("fresh".to_string()),
            hits,
            bytes: 320,
            seen_saved: 0,
            preds: vec!["file:".to_string()],
            q: q.map(ToString::to_string),
        }
    }

    #[test]
    fn telemetry_module_never_calls_fsync_or_sync_all() {
        let src = include_str!("telemetry.rs");
        // Strip comments/test module to inspect production code strictly.
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        let code_only: String = prod
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!code_only.contains("sync_all("), "telemetry must never call sync_all");
        assert!(!code_only.contains("sync_data("), "telemetry must never call sync_data");
        assert!(!code_only.contains("fsync("), "telemetry must never call fsync");
        assert!(!code_only.contains("rusqlite"), "telemetry must never open SQLite");
    }

    #[test]
    fn ring_rotation_caps_disk_at_two_times_max_bytes() {
        let tmp = TempDir::new().unwrap();
        let cfg = TelemetryConfig {
            enabled: true,
            max_bytes: 1024,
            flush_interval_secs: 60,
            record_queries: true,
        };
        for i in 0..80 {
            let ev = sample_event("find", Some(i % 2), Some("handleOrder"));
            record_event_to_dir(tmp.path(), &cfg, &ev);
        }
        let (active, prev) = telemetry_disk_bytes(tmp.path());
        assert!(active > 0 && prev > 0, "expected rotation into usage.prev.jsonl");
        // Each file stays <= max_bytes + 1 single event (< 512 B)
        assert!(
            active + prev <= cfg.max_bytes * 2 + 1024,
            "ring exceeded cap: active={active}, prev={prev}"
        );
        let events = read_telemetry_events(tmp.path());
        assert!(!events.is_empty());
    }

    #[test]
    fn concurrent_o_append_produces_zero_torn_lines() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        let cfg = TelemetryConfig {
            enabled: true,
            max_bytes: 2 * 1024 * 1024,
            flush_interval_secs: 60,
            record_queries: true,
        };
        let mut handles = Vec::new();
        for t in 0..8 {
            let d = dir.clone();
            let c = cfg.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..50 {
                    let ev = sample_event("find", Some(i), Some(&format!("sym_{t}_{i}")));
                    record_event_to_dir(&d, &c, &ev);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let raw = fs::read_to_string(dir.join(USAGE_LOG_FILE)).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 400);
        for line in lines {
            let parsed: TelemetryEvent =
                serde_json::from_str(line).expect("zero torn JSONL lines under concurrent O_APPEND");
            assert_eq!(parsed.v, TELEMETRY_SCHEMA_VERSION);
        }
    }

    #[test]
    fn batcher_buffers_in_ram_and_flushes_on_drop() {
        let tmp = TempDir::new().unwrap();
        let cfg = TelemetryConfig {
            enabled: true,
            max_bytes: 2 * 1024 * 1024,
            flush_interval_secs: 3600,
            record_queries: true,
        };
        {
            let batcher = TelemetryBatcher::with_dir(cfg.clone(), Some(tmp.path().to_path_buf()));
            let mut ev = sample_event("find", Some(0), Some("missingSym"));
            ev.src = "mcp".to_string();
            ev.seen_saved = 3;
            batcher.record(&ev);
            batcher.record(&ev);
            // Still buffered in RAM (zero disk file created before interval/drop!)
            assert!(!tmp.path().join(USAGE_LOG_FILE).exists());
        }
        // Drop flushed both buffered events in one write.
        let summary = analyze_telemetry(tmp.path(), cfg.max_bytes, 10);
        assert_eq!(summary.total_events, 2);
        assert_eq!(summary.mcp_events, 2);
        assert_eq!(summary.zero_hit_events, 2);
        assert_eq!(summary.seen_bodies_saved, 6);
        assert_eq!(summary.top_zero_hits[0].query, "missingSym");
    }
}
