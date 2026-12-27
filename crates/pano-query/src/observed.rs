//! Passive runtime/test trace importer and Test-Impact Analysis (`pano-query::observed`).
//!
//! Passively ingests standard unmodified coverage formats (`NODE_V8_COVERAGE` JSON,
//! Go `-coverprofile`, `coverage.py` JSON, and LCOV) into `panograph.db`'s
//! `observed_edges` table (`EdgeFlags::OBSERVED`) and computes exact minimal
//! affected test sets combining passive `[OBS]` evidence with static reverse CSR.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

use pano_core::{EdgeFlags, EdgeKind, FileId, NodeId, NodeKind};
use pano_storage::{ObservedEdgeRecord, PanoDb};
use serde::{Deserialize, Serialize};

use crate::engine::{QueryEngine, normalize_rel_path};
use crate::selector::MAX_TRAVERSAL_DEPTH;
use crate::{QueryError, Result};

/// `observed_edges.source_kind` code for `NODE_V8_COVERAGE` JSON.
pub const OBSERVED_SOURCE_V8: u8 = 1;
/// `observed_edges.source_kind` code for Go `-coverprofile`.
pub const OBSERVED_SOURCE_GO_COVER: u8 = 2;
/// `observed_edges.source_kind` code for `coverage.py` JSON.
pub const OBSERVED_SOURCE_COVERAGE_PY: u8 = 3;
/// `observed_edges.source_kind` code for LCOV (`TN:`/`SF:`/`FNDA:`/`DA:`).
pub const OBSERVED_SOURCE_LCOV: u8 = 4;

/// Supported passive coverage/trace artifact formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageFormat {
    Auto,
    NodeV8,
    GoCoverProfile,
    CoveragePyJson,
    Lcov,
}

impl CoverageFormat {
    #[must_use]
    pub const fn source_kind(self) -> u8 {
        match self {
            Self::NodeV8 => OBSERVED_SOURCE_V8,
            Self::GoCoverProfile => OBSERVED_SOURCE_GO_COVER,
            Self::CoveragePyJson => OBSERVED_SOURCE_COVERAGE_PY,
            Self::Lcov => OBSERVED_SOURCE_LCOV,
            Self::Auto => 0,
        }
    }
}

/// Summary returned after passively importing a coverage artifact into `panograph.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportCoverageReport {
    pub format: CoverageFormat,
    pub edges_written: usize,
    pub files_matched: usize,
    pub symbols_covered: usize,
    pub artifact_hash_hex: String,
}

/// How a test was linked to a changed symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestEvidence {
    /// Directly observed via passive runtime/coverage trace (`[OBS]`).
    Observed,
    /// Reachable via static call/import/contract graph.
    Static,
    /// Evidenced by both passive runtime traces and static graph traversal.
    Both,
}

impl TestEvidence {
    /// Human-readable provenance label distinguishing runtime-measured (`[OBS]`)
    /// from static CSR inference (`W1.2`).
    #[must_use]
    pub const fn provenance_label(self) -> &'static str {
        match self {
            Self::Observed => "Measured ([OBS])",
            Self::Static => "Inferred (static CSR)",
            Self::Both => "Measured ([OBS]) + Inferred (static CSR)",
        }
    }
}

/// Single affected test entry returned by Test-Impact Analysis (`tia_for_*`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffectedTest {
    pub test_nid: Option<NodeId>,
    pub test_name: String,
    pub file_path: String,
    pub evidence: TestEvidence,
    #[serde(default)]
    pub provenance_label: String,
    pub hit_count: u32,
    pub distance: u8,
    pub covered_targets: Vec<String>,
}

/// Minimal affected test set computed by [`tia_for_symbols`] or [`tia_for_diff`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TiaReport {
    pub changed_symbols: Vec<NodeId>,
    pub affected_tests: Vec<AffectedTest>,
    pub observed_test_count: usize,
    pub static_test_count: usize,
}

struct ParsedCoverage {
    format: CoverageFormat,
    records: Vec<ObservedEdgeRecord>,
    files_matched: usize,
    symbols_covered: usize,
    artifact_hash: [u8; 16],
}

/// Passively parse a coverage artifact and persist deduplicated `observed_edges` rows
/// into `panograph.db`.
pub fn import_coverage_into_db(
    db: &PanoDb,
    engine: &QueryEngine,
    raw: &str,
    format: CoverageFormat,
    test_symbol: Option<&str>,
) -> Result<ImportCoverageReport> {
    let parsed = parse_coverage_internal(engine, raw, format, test_symbol)?;
    for rec in &parsed.records {
        db.upsert_observed_edge(rec)?;
    }
    Ok(ImportCoverageReport {
        format: parsed.format,
        edges_written: parsed.records.len(),
        files_matched: parsed.files_matched,
        symbols_covered: parsed.symbols_covered,
        artifact_hash_hex: hex_16(&parsed.artifact_hash),
    })
}

/// Parse a coverage artifact into [`ObservedEdgeRecord`] rows without writing to SQLite.
pub fn parse_coverage_to_observed_edges(
    engine: &QueryEngine,
    raw: &str,
    format: CoverageFormat,
    test_symbol: Option<&str>,
) -> Result<(CoverageFormat, Vec<ObservedEdgeRecord>)> {
    let parsed = parse_coverage_internal(engine, raw, format, test_symbol)?;
    Ok((parsed.format, parsed.records))
}

fn parse_coverage_internal(
    engine: &QueryEngine,
    raw: &str,
    format: CoverageFormat,
    test_symbol: Option<&str>,
) -> Result<ParsedCoverage> {
    let detected = match format {
        CoverageFormat::Auto => detect_coverage_format(raw)?,
        explicit => explicit,
    };

    let digest = blake3::hash(raw.as_bytes());
    let mut artifact_hash = [0u8; 16];
    artifact_hash.copy_from_slice(&digest.as_bytes()[..16]);
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let default_test_nid = resolve_test_nid(engine, test_symbol);

    // Pre-index live nodes by FileId for fast line/name mapping.
    let mut nodes_by_file: HashMap<FileId, Vec<pano_storage::NodeRecord>> = HashMap::new();
    for nid in engine.all_live_node_ids() {
        if let Some(rec) = engine.get_node(nid) {
            if rec.kind != NodeKind::File {
                nodes_by_file.entry(rec.file_id).or_default().push(rec);
            }
        }
    }

    // Map `(src_nid, dst_nid, test_nid) -> hit_count`.
    let mut hits: BTreeMap<(NodeId, NodeId, u32), u32> = BTreeMap::new();
    let mut matched_files: HashSet<FileId> = HashSet::new();
    let mut covered_nids: HashSet<NodeId> = HashSet::new();

    match detected {
        CoverageFormat::NodeV8 => {
            parse_node_v8(
                engine,
                raw,
                default_test_nid,
                &nodes_by_file,
                &mut hits,
                &mut matched_files,
                &mut covered_nids,
            )?;
        }
        CoverageFormat::GoCoverProfile => {
            parse_go_coverprofile(
                engine,
                raw,
                default_test_nid,
                &nodes_by_file,
                &mut hits,
                &mut matched_files,
                &mut covered_nids,
            );
        }
        CoverageFormat::CoveragePyJson => {
            parse_coverage_py_json(
                engine,
                raw,
                default_test_nid,
                &nodes_by_file,
                &mut hits,
                &mut matched_files,
                &mut covered_nids,
            )?;
        }
        CoverageFormat::Lcov => {
            parse_lcov(
                engine,
                raw,
                default_test_nid,
                &nodes_by_file,
                &mut hits,
                &mut matched_files,
                &mut covered_nids,
            );
        }
        CoverageFormat::Auto => unreachable!(),
    }

    let source_kind = detected.source_kind();
    let records: Vec<ObservedEdgeRecord> = hits
        .into_iter()
        .map(|((src_nid, dst_nid, test_nid), hit_count)| ObservedEdgeRecord {
            src_nid,
            dst_nid,
            source_kind,
            test_nid,
            hit_count: hit_count.max(1),
            confidence: 95,
            observed_at: now_ts,
            artifact_hash,
        })
        .collect();

    Ok(ParsedCoverage {
        format: detected,
        records,
        files_matched: matched_files.len(),
        symbols_covered: covered_nids.len(),
        artifact_hash,
    })
}

/// Detect standard coverage format from raw artifact text.
pub fn detect_coverage_format(raw: &str) -> Result<CoverageFormat> {
    let trimmed = raw.trim_start();
    if trimmed.starts_with('{') {
        let val: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|e| QueryError::InvalidCoverage(format!("invalid JSON coverage: {e}")))?;
        if val.get("result").is_some() {
            return Ok(CoverageFormat::NodeV8);
        }
        if val.get("files").is_some() {
            return Ok(CoverageFormat::CoveragePyJson);
        }
        return Err(QueryError::InvalidCoverage(
            "unrecognized JSON coverage schema (expected V8 `result` or coverage.py `files`)"
                .to_string(),
        ));
    }
    if trimmed.starts_with("mode:") {
        return Ok(CoverageFormat::GoCoverProfile);
    }
    if trimmed.contains("SF:") || trimmed.starts_with("TN:") || trimmed.contains("end_of_record") {
        return Ok(CoverageFormat::Lcov);
    }
    Err(QueryError::InvalidCoverage(
        "could not auto-detect coverage format (supported: V8 JSON, Go coverprofile, coverage.py JSON, LCOV)"
            .to_string(),
    ))
}

fn parse_node_v8(
    engine: &QueryEngine,
    raw: &str,
    default_test_nid: Option<NodeId>,
    nodes_by_file: &HashMap<FileId, Vec<pano_storage::NodeRecord>>,
    hits: &mut BTreeMap<(NodeId, NodeId, u32), u32>,
    matched_files: &mut HashSet<FileId>,
    covered_nids: &mut HashSet<NodeId>,
) -> Result<()> {
    let val: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| QueryError::InvalidCoverage(format!("invalid V8 coverage JSON: {e}")))?;
    let Some(scripts) = val.get("result").and_then(|v| v.as_array()) else {
        return Err(QueryError::InvalidCoverage(
            "V8 coverage JSON missing `result` array".to_string(),
        ));
    };

    for script in scripts {
        let Some(url) = script.get("url").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(fid) = match_artifact_path_to_file(engine, url) else {
            continue;
        };
        matched_files.insert(fid);
        let Some(file_nodes) = nodes_by_file.get(&fid) else {
            continue;
        };
        let file_text = engine
            .get_file(fid)
            .and_then(|fe| std::fs::read_to_string(engine.repo_root().join(&fe.path)).ok());

        let Some(funcs) = script.get("functions").and_then(|v| v.as_array()) else {
            continue;
        };
        for func in funcs {
            let fn_name = func
                .get("functionName")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let Some(ranges) = func.get("ranges").and_then(|v| v.as_array()) else {
                continue;
            };
            let max_count: u32 = ranges
                .iter()
                .filter_map(|r| r.get("count").and_then(|c| c.as_u64()))
                .map(|c| c.min(u64::from(u32::MAX)) as u32)
                .max()
                .unwrap_or(0);
            if max_count == 0 {
                continue;
            }

            let mut matched_any = false;
            if !fn_name.is_empty() {
                for rec in file_nodes {
                    if rec.name == fn_name || rec.qualified_name.ends_with(&format!(".{fn_name}")) {
                        record_hit(hits, covered_nids, default_test_nid, rec.nid, max_count);
                        matched_any = true;
                    }
                }
            }
            if !matched_any {
                if let Some(ref text) = file_text {
                    for r in ranges {
                        let count = r
                            .get("count")
                            .and_then(|c| c.as_u64())
                            .unwrap_or(0) as u32;
                        if count == 0 {
                            continue;
                        }
                        let start_off = r
                            .get("startOffset")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0) as usize;
                        let end_off = r
                            .get("endOffset")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(start_off as u64) as usize;
                        let start_line = byte_offset_to_line(text, start_off);
                        let end_line = byte_offset_to_line(text, end_off);
                        for rec in file_nodes {
                            if rec.start_line <= end_line && start_line <= rec.end_line {
                                record_hit(hits, covered_nids, default_test_nid, rec.nid, count);
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn parse_go_coverprofile(
    engine: &QueryEngine,
    raw: &str,
    default_test_nid: Option<NodeId>,
    nodes_by_file: &HashMap<FileId, Vec<pano_storage::NodeRecord>>,
    hits: &mut BTreeMap<(NodeId, NodeId, u32), u32>,
    matched_files: &mut HashSet<FileId>,
    covered_nids: &mut HashSet<NodeId>,
) {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("mode:") {
            continue;
        }
        // Format: `<file>:<startLine>.<col>,<endLine>.<col> <numStmt> <count>`
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let count: u32 = parts[2].parse().unwrap_or(0);
        if count == 0 {
            continue;
        }
        let Some((file_part, span_part)) = parts[0].rsplit_once(':') else {
            continue;
        };
        let Some((start_pos, end_pos)) = span_part.split_once(',') else {
            continue;
        };
        let start_line: u32 = start_pos
            .split('.')
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let end_line: u32 = end_pos
            .split('.')
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(start_line);
        if start_line == 0 {
            continue;
        }

        let Some(fid) = match_artifact_path_to_file(engine, file_part) else {
            continue;
        };
        matched_files.insert(fid);
        if let Some(file_nodes) = nodes_by_file.get(&fid) {
            for rec in file_nodes {
                if rec.start_line <= end_line && start_line <= rec.end_line {
                    record_hit(hits, covered_nids, default_test_nid, rec.nid, count);
                }
            }
        }
    }
}

fn parse_coverage_py_json(
    engine: &QueryEngine,
    raw: &str,
    default_test_nid: Option<NodeId>,
    nodes_by_file: &HashMap<FileId, Vec<pano_storage::NodeRecord>>,
    hits: &mut BTreeMap<(NodeId, NodeId, u32), u32>,
    matched_files: &mut HashSet<FileId>,
    covered_nids: &mut HashSet<NodeId>,
) -> Result<()> {
    let val: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| QueryError::InvalidCoverage(format!("invalid coverage.py JSON: {e}")))?;
    let Some(files_obj) = val.get("files").and_then(|v| v.as_object()) else {
        return Err(QueryError::InvalidCoverage(
            "coverage.py JSON missing `files` object".to_string(),
        ));
    };

    for (path_key, entry) in files_obj {
        let Some(fid) = match_artifact_path_to_file(engine, path_key) else {
            continue;
        };
        matched_files.insert(fid);
        let Some(exec_lines) = entry.get("executed_lines").and_then(|v| v.as_array()) else {
            continue;
        };
        let lines: Vec<u32> = exec_lines
            .iter()
            .filter_map(|v| v.as_u64().map(|n| n as u32))
            .collect();
        if let Some(file_nodes) = nodes_by_file.get(&fid) {
            for rec in file_nodes {
                let hit_lines = lines
                    .iter()
                    .filter(|&&ln| rec.start_line <= ln && ln <= rec.end_line)
                    .count() as u32;
                if hit_lines > 0 {
                    record_hit(hits, covered_nids, default_test_nid, rec.nid, hit_lines);
                }
            }
        }
    }
    Ok(())
}

fn parse_lcov(
    engine: &QueryEngine,
    raw: &str,
    default_test_nid: Option<NodeId>,
    nodes_by_file: &HashMap<FileId, Vec<pano_storage::NodeRecord>>,
    hits: &mut BTreeMap<(NodeId, NodeId, u32), u32>,
    matched_files: &mut HashSet<FileId>,
    covered_nids: &mut HashSet<NodeId>,
) {
    let mut current_test_nid = default_test_nid;
    let mut current_fid: Option<FileId> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(tn) = trimmed.strip_prefix("TN:") {
            let tn = tn.trim();
            if !tn.is_empty() {
                current_test_nid = resolve_test_nid(engine, Some(tn)).or(default_test_nid);
            }
        } else if let Some(sf) = trimmed.strip_prefix("SF:") {
            current_fid = match_artifact_path_to_file(engine, sf.trim());
            if let Some(fid) = current_fid {
                matched_files.insert(fid);
            }
        } else if let Some(fnda) = trimmed.strip_prefix("FNDA:") {
            if let Some(fid) = current_fid {
                if let Some((cnt_s, name)) = fnda.split_once(',') {
                    let count: u32 = cnt_s.trim().parse().unwrap_or(0);
                    if count > 0 {
                        if let Some(file_nodes) = nodes_by_file.get(&fid) {
                            for rec in file_nodes {
                                if rec.name == name.trim()
                                    || rec
                                        .qualified_name
                                        .ends_with(&format!(".{}", name.trim()))
                                    || rec
                                        .qualified_name
                                        .ends_with(&format!("::{}", name.trim()))
                                {
                                    record_hit(
                                        hits,
                                        covered_nids,
                                        current_test_nid,
                                        rec.nid,
                                        count,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        } else if let Some(da) = trimmed.strip_prefix("DA:") {
            if let Some(fid) = current_fid {
                let mut parts = da.split(',');
                let ln: u32 = parts.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
                let count: u32 = parts.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
                if ln > 0 && count > 0 {
                    if let Some(file_nodes) = nodes_by_file.get(&fid) {
                        for rec in file_nodes {
                            if rec.start_line <= ln && ln <= rec.end_line {
                                record_hit(hits, covered_nids, current_test_nid, rec.nid, count);
                            }
                        }
                    }
                }
            }
        } else if trimmed == "end_of_record" {
            current_fid = None;
        }
    }
}

fn record_hit(
    hits: &mut BTreeMap<(NodeId, NodeId, u32), u32>,
    covered_nids: &mut HashSet<NodeId>,
    test_nid: Option<NodeId>,
    target_nid: NodeId,
    count: u32,
) {
    let (src_nid, raw_test_nid) = match test_nid {
        Some(t) => (t, t.raw()),
        None => (target_nid, 0),
    };
    covered_nids.insert(target_nid);
    let entry = hits.entry((src_nid, target_nid, raw_test_nid)).or_insert(0);
    *entry = entry.saturating_add(count.max(1));
}

fn resolve_test_nid(engine: &QueryEngine, test_symbol: Option<&str>) -> Option<NodeId> {
    let raw = test_symbol?.trim();
    if raw.is_empty() {
        return None;
    }
    let sym_hits = engine.lookup_symbol_nodes(raw);
    if let Some(&first) = sym_hits.first() {
        return Some(first);
    }
    if let Some(fe) = engine.file_by_path(raw) {
        for nid in engine.all_live_node_ids() {
            if let Some(rec) = engine.get_node(nid) {
                if rec.file_id == fe.file_id {
                    return Some(rec.nid);
                }
            }
        }
    }
    None
}

fn match_artifact_path_to_file(engine: &QueryEngine, raw_path: &str) -> Option<FileId> {
    let cleaned = raw_path
        .trim()
        .strip_prefix("file://")
        .unwrap_or(raw_path.trim());
    let norm = normalize_rel_path(cleaned);

    // 1. Exact relative match
    if let Some(fe) = engine.file_by_path(&norm) {
        return Some(fe.file_id);
    }
    // 2. Strip repo_root prefix if absolute
    let root_str = normalize_rel_path(&engine.repo_root().to_string_lossy());
    if let Some(rel) = norm
        .strip_prefix(&format!("{root_str}/"))
        .or_else(|| norm.strip_prefix(&root_str))
    {
        let rel = rel.trim_start_matches('/');
        if let Some(fe) = engine.file_by_path(rel) {
            return Some(fe.file_id);
        }
    }
    // 3. Longest suffix match (handles Go module paths like `github.com/org/repo/pkg/a.go`)
    let mut best: Option<(usize, FileId)> = None;
    for fe in engine.all_files() {
        if norm.ends_with(&format!("/{}", fe.path)) || norm == fe.path {
            let score = fe.path.len();
            if best.is_none_or(|(b, _)| score > b) {
                best = Some((score, fe.file_id));
            }
        }
    }
    best.map(|(_, id)| id)
}

fn byte_offset_to_line(content: &str, offset: usize) -> u32 {
    let clamped = offset.min(content.len());
    let mut line = 1u32;
    for &b in &content.as_bytes()[..clamped] {
        if b == b'\n' {
            line += 1;
        }
    }
    line
}

// ============================================================================
// Test-Impact Analysis (TIA) — Passive [OBS] + Static CSR
// ============================================================================

/// True for a runnable test: a test function or method, or a test file whose cases are
/// anonymous callbacks (`it(...)`, `describe(...)`) that belong to the file node.
///
/// `NodeDetail::is_test` alone is too wide here. It covers every symbol in a test file, so
/// fixtures, fakes and builders would be reported as tests to run.
pub(crate) fn is_test_case(engine: &QueryEngine, detail: &crate::NodeDetail) -> bool {
    if !detail.is_test {
        return false;
    }
    match detail.kind {
        NodeKind::Function | NodeKind::Method => {
            has_test_name(&detail.name) || has_test_marker(engine, detail)
        }
        NodeKind::File => is_test_file_name(&detail.file_path),
        _ => false,
    }
}

/// The runnable test at `nid`, without the texts of the database.
fn test_case_at(engine: &QueryEngine, nid: NodeId) -> Option<crate::NodeDetail> {
    engine.node_facts(nid).filter(|n| is_test_case(engine, n))
}

/// `test_x`, `x_test`, `testX`, `TestX`, `it(...)`, `describe(...)`, `test(...)`.
fn has_test_name(name: &str) -> bool {
    if name.ends_with("_test") {
        return true;
    }
    if let Some(rest) = name.strip_prefix("test").or_else(|| name.strip_prefix("Test")) {
        return rest
            .chars()
            .next()
            .is_none_or(|c| !c.is_lowercase());
    }
    ["it", "describe"].iter().any(|call| {
        name.strip_prefix(call)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(['(', '.']))
    })
}

/// True when an attribute or decorator marks the function as a test (`#[test]`,
/// `#[tokio::test]`, `@Test`, `[Fact]`). `#[cfg(test)]` marks helpers too, so it does not count.
fn has_test_marker(engine: &QueryEngine, detail: &crate::NodeDetail) -> bool {
    let is_marker = |raw: &str| {
        let text = raw
            .trim()
            .trim_start_matches(['#', '@', '[', '!'])
            .to_ascii_lowercase();
        let name = text.split(['(', ']', ' ', ',']).next().unwrap_or_default();
        let leaf = name.rsplit([':', '.']).next().unwrap_or_default();
        matches!(
            leaf,
            "test" | "rstest" | "test_case" | "parameterizedtest" | "repeatedtest" | "testmethod"
                | "testcase" | "fact" | "theory" | "wasm_bindgen_test" | "quickcheck"
        )
    };
    let decorators = engine.get_node_detail(detail.nid).and_then(|d| d.decorators);
    if decorators.iter().any(|d| is_marker(d)) {
        return true;
    }
    // Not every extractor or legacy index stores attributes: read the lines above the symbol.
    let end = detail.start_line.saturating_sub(1);
    if end == 0 {
        return false;
    }
    engine
        .read_source_lines(&detail.file_path, end.saturating_sub(7).max(1), end)
        .unwrap_or_default()
        .iter()
        .rev()
        .map(|(_, text)| text.trim())
        .take_while(|t| t.starts_with(['#', '@', '[']) || t.starts_with("//"))
        .any(|t| !t.starts_with("//") && is_marker(t))
}

/// True for file names that test runners collect (`x.test.ts`, `x_spec.rb`, `test_x.py`).
fn is_test_file_name(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let file = lower.rsplit('/').next().unwrap_or(&lower);
    let stem = file.rsplit_once('.').map_or(file, |(stem, _)| stem);
    stem.starts_with("test_")
        || [".test", ".spec", "_test", "_spec", "-test", "-spec"]
            .iter()
            .any(|suffix| stem.ends_with(suffix))
        || lower.contains("__tests__/")
}

/// Compute the minimal affected test set for a set of changed `NodeId`s, combining
/// passive `[OBS]` runtime/coverage edges and static reverse CSR traversal.
#[must_use]
pub fn tia_for_symbols(engine: &QueryEngine, changed_nids: &[NodeId], depth: u8) -> TiaReport {
    let max_depth = depth.clamp(1, MAX_TRAVERSAL_DEPTH);
    let mut ordered_seeds: Vec<NodeId> = changed_nids.to_vec();
    ordered_seeds.sort_by(|&a, &b| {
        let key = |nid: NodeId| {
            let f = engine.node_facts(nid);
            let path = f.as_ref().map(|d| d.file_path.clone()).unwrap_or_default();
            let line = f.as_ref().map_or(u32::MAX, |d| d.start_line);
            let qname = f
                .as_ref()
                .map(|d| d.qualified_name.clone())
                .unwrap_or_default();
            (path, line, qname, nid)
        };
        key(a).cmp(&key(b))
    });
    let mut by_key: BTreeMap<String, AffectedTest> = BTreeMap::new();

    // 1. Passive `[OBS]` runtime/test evidence from `observed_edges`
    for &target_nid in &ordered_seeds {
        let target_name = engine
            .get_node(target_nid)
            .map(|r| r.qualified_name)
            .unwrap_or_else(|| format!("nid:{}", target_nid.raw()));
        for obs in engine.observed_for_target(target_nid) {
            let test_node = if obs.test_nid != 0 {
                engine.get_node_detail(NodeId(obs.test_nid))
            } else if obs.src_nid != target_nid {
                engine
                    .get_node_detail(obs.src_nid)
                    .filter(|d| is_test_case(engine, d))
            } else {
                None
            };
            let Some(td) = test_node else {
                continue;
            };
            let key = format!("{}::{}", td.file_path, td.qualified_name);
            let entry = by_key.entry(key).or_insert_with(|| AffectedTest {
                test_nid: Some(td.nid),
                test_name: td.qualified_name.clone(),
                file_path: td.file_path.clone(),
                evidence: TestEvidence::Observed,
                provenance_label: TestEvidence::Observed.provenance_label().to_string(),
                hit_count: 0,
                distance: 1,
                covered_targets: Vec::new(),
            });
            entry.hit_count = entry.hit_count.saturating_add(obs.hit_count);
            if !entry.covered_targets.contains(&target_name) {
                entry.covered_targets.push(target_name.clone());
            }
        }
    }

    // 2. Static reverse CSR traversal (up to `max_depth` hops).
    // Track enclosing `File` nodes whose file-level `Imports` dependents have already been
    // explored so tests that import a module via dynamic `import('./+server')` or barrel
    // re-exports are reached from any impacted symbol in that module without dragging in
    // unrelated sibling symbols.
    let mut visited: HashSet<NodeId> = ordered_seeds.iter().copied().collect();
    let mut visited_import_files: HashSet<FileId> = HashSet::new();
    let mut queue: VecDeque<(NodeId, u8, String)> = VecDeque::new();
    for &nid in &ordered_seeds {
        let tname = engine
            .get_node(nid)
            .map(|r| r.qualified_name)
            .unwrap_or_else(|| format!("nid:{}", nid.raw()));
        queue.push_back((nid, 0, tname));
    }

    let mut record_test = |detail: &crate::NodeDetail,
                           next_dist: u8,
                           is_obs_edge: bool,
                           origin_name: &str| {
        let key = format!("{}::{}", detail.file_path, detail.qualified_name);
        match by_key.get_mut(&key) {
            Some(existing) => {
                if (!is_obs_edge && existing.evidence == TestEvidence::Observed)
                    || (is_obs_edge && existing.evidence == TestEvidence::Static)
                {
                    existing.evidence = TestEvidence::Both;
                    existing.provenance_label = TestEvidence::Both.provenance_label().to_string();
                }
                existing.distance = existing.distance.min(next_dist);
                if !existing.covered_targets.contains(&origin_name.to_string()) {
                    existing.covered_targets.push(origin_name.to_string());
                }
            }
            None => {
                let ev = if is_obs_edge {
                    TestEvidence::Observed
                } else {
                    TestEvidence::Static
                };
                by_key.insert(
                    key,
                    AffectedTest {
                        test_nid: Some(detail.nid),
                        test_name: detail.qualified_name.clone(),
                        file_path: detail.file_path.clone(),
                        evidence: ev,
                        provenance_label: ev.provenance_label().to_string(),
                        hit_count: u32::from(is_obs_edge),
                        distance: next_dist,
                        covered_targets: vec![origin_name.to_string()],
                    },
                );
            }
        }
    };

    while let Some((curr, dist, origin_name)) = queue.pop_front() {
        if dist >= max_depth {
            continue;
        }
        let next_dist = dist + 1;
        for edge in engine.reverse_neighbors(curr) {
            if edge.kind == EdgeKind::Contains {
                continue;
            }
            if let Some(detail) = test_case_at(engine, edge.peer) {
                record_test(
                    &detail,
                    next_dist,
                    edge.flags.contains(EdgeFlags::OBSERVED),
                    &origin_name,
                );
            }
            if visited.insert(edge.peer) {
                queue.push_back((edge.peer, next_dist, origin_name.clone()));
            }
        }

        // File-level import bridge: when `curr` is a non-test symbol inside a file `F`,
        // also inspect `Imports` edges targeting `F`'s File node (e.g. `await import('./+server')`
        // or barrel re-exports) so importers of an impacted module are reached cleanly.
        if let Some(curr_rec) = engine.get_node(curr) {
            if curr_rec.kind != NodeKind::File
                && !engine
                    .file_entry(curr_rec.file_id)
                    .is_some_and(|f| f.is_test)
                && visited_import_files.insert(curr_rec.file_id)
            {
                if let Some(file_nid) = engine.file_node_id(curr_rec.file_id) {
                    for edge in engine.reverse_neighbors(file_nid) {
                        if edge.kind != EdgeKind::Imports {
                            continue;
                        }
                        // If the importing file explicitly imported specific symbols from `F`
                        // (e.g. `from main import app`), only bridge when at least one of those
                        // imported symbols is `curr` or already impacted (`visited`), never when
                        // the importer only named an unrelated symbol. Whole-module imports
                        // (Go package, `import *`, dynamic `import('./+server')`) have 0 explicit
                        // symbol imports into `F` and still traverse cleanly.
                        let mut has_explicit_sym_import = false;
                        let mut imports_impacted_sym = false;
                        for fwd in engine.forward_neighbors(edge.peer) {
                            if fwd.kind != EdgeKind::Imports {
                                continue;
                            }
                            if let Some(sym_rec) = engine.get_node(fwd.peer)
                                && sym_rec.file_id == curr_rec.file_id
                                && !matches!(
                                    sym_rec.kind,
                                    NodeKind::File | NodeKind::Import | NodeKind::Export
                                )
                            {
                                has_explicit_sym_import = true;
                                if fwd.peer == curr || visited.contains(&fwd.peer) {
                                    imports_impacted_sym = true;
                                    break;
                                }
                            }
                        }
                        if has_explicit_sym_import && !imports_impacted_sym {
                            continue;
                        }
                        if let Some(detail) = test_case_at(engine, edge.peer) {
                            record_test(
                                &detail,
                                next_dist,
                                edge.flags.contains(EdgeFlags::OBSERVED),
                                &origin_name,
                            );
                        }
                        if visited.insert(edge.peer) {
                            queue.push_back((edge.peer, next_dist, origin_name.clone()));
                        }
                    }
                }
            }
        }
    }

    let mut affected_tests: Vec<AffectedTest> = by_key.into_values().collect();
    // A test file stands in for its cases only when no named case in it was reached.
    let is_file_entry = |t: &AffectedTest| {
        t.test_nid
            .and_then(|n| engine.get_node(n))
            .is_some_and(|r| r.kind == NodeKind::File)
    };
    let files_with_named_cases: HashSet<String> = affected_tests
        .iter()
        .filter(|t| !is_file_entry(t))
        .map(|t| t.file_path.clone())
        .collect();
    affected_tests.retain(|t| !is_file_entry(t) || !files_with_named_cases.contains(&t.file_path));
    affected_tests.sort_by(|a, b| {
        evidence_rank(a.evidence)
            .cmp(&evidence_rank(b.evidence))
            .then_with(|| a.distance.cmp(&b.distance))
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.test_name.cmp(&b.test_name))
    });

    let observed_test_count = affected_tests
        .iter()
        .filter(|t| matches!(t.evidence, TestEvidence::Observed | TestEvidence::Both))
        .count();
    let static_test_count = affected_tests
        .iter()
        .filter(|t| matches!(t.evidence, TestEvidence::Static | TestEvidence::Both))
        .count();

    TiaReport {
        changed_symbols: changed_nids.to_vec(),
        affected_tests,
        observed_test_count,
        static_test_count,
    }
}

/// Compute minimal affected test set for the current working-tree diff or git ref range.
pub fn tia_for_diff(
    engine: &QueryEngine,
    diff_spec: Option<&str>,
    depth: u8,
) -> Result<TiaReport> {
    let changed_files = engine.git_diff_files(diff_spec);
    let fset: BTreeSet<FileId> = changed_files
        .iter()
        .filter_map(|p| engine.file_by_path(p).map(|fe| fe.file_id))
        .collect();
    let mut changed_nids = Vec::new();
    for nid in engine.all_live_node_ids() {
        if let Some(rec) = engine.get_node(nid) {
            if fset.contains(&rec.file_id) && rec.kind != NodeKind::File {
                changed_nids.push(nid);
            }
        }
    }
    Ok(tia_for_symbols(engine, &changed_nids, depth))
}

const fn evidence_rank(ev: TestEvidence) -> u8 {
    match ev {
        TestEvidence::Both => 0,
        TestEvidence::Observed => 1,
        TestEvidence::Static => 2,
    }
}

fn hex_16(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
