//! 4-Tier Body-First callsite-sliced knapsack & lossless compact-tree wire formatter
//! (`pano-query::knapsack`).
//!
//! Solves the `97.8% -> 70.7%` mention-vs-body cliff under the `22K` char default
//! budget (`DEFAULT_MAX_CHARS = 22_000`) by reserving:
//! - **Tier 1 (55%):** Verbatim source bodies of directly matched & flow-spine symbols
//!   (callsite-sliced around matched callsites when `>120` lines, never dropping the
//!   primary target body, with `@seen` 1-line dedup across a shared `epoch`).
//! - **Tier 2 (25%):** 1-line typed signatures + file:line spans of 1-hop neighbors.
//! - **Tier 3 (12%):** Guarded `FLOW:`, `BLAST:`, `CONTRACTS:`, and `TESTS:` summaries.
//! - **Tier 4 (8%):** Lossless `MORE:` overflow pointers + `NOTE:` dynamic boundaries
//!   (zero silent drops).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;
use std::path::Path;

use pano_core::{EdgeKind, FileId, NodeId};
use serde::{Deserialize, Serialize};

use crate::engine::{
    ContractGroup, DynamicBoundary, FindResult, FlowPath, ImpactedSymbol, NO_PATH_PREFIX,
    NodeDetail, QueryEngine, SYNTAX_WARNING_PREFIX, contract_in_flows, contract_relevance,
    is_contract_shaped,
};
use crate::observed::AffectedTest;

/// Default wire character budget (`22,000` chars).
pub const DEFAULT_MAX_CHARS: usize = 22_000;

/// Line-count threshold above which Tier 1 bodies switch to callsite-sliced hunks.
pub const CALLSITE_SLICE_THRESHOLD: usize = 120;

/// Large bodies shown whole past [`CALLSITE_SLICE_THRESHOLD`] when budget allows, in rank order.
/// Symbols that need no exemption do not use up this count.
const TOP_RANK_COUNT: usize = 2;
/// Line limit for a whole top-ranked body.
const TOP_RANK_MAX_LINES: usize = 220;
/// Character limit for a whole top-ranked body.
const TOP_RANK_MAX_CHARS: usize = 7_500;
/// Line limit for the function that a one-symbol query names. Little else competes for Tier 1.
const FOCUSED_MAX_LINES: usize = 400;
/// Character limit for the same function.
const FOCUSED_MAX_CHARS: usize = 14_000;
/// Last lines of that function that stay when it does not fit.
const HEAD_FILL_TAIL_LINES: usize = 4;
/// Share of Tier 1 the top-ranked bodies may fill before rank 2 is sliced, so that bodies
/// from other files still fit.
const TOP_RANK_SHARE_PERCENT: usize = 65;

/// Methods printed because they call through a function field of the top-ranked type.
const FIELD_CALL_SITES: usize = 2;

/// Largest `limit` that MCP `pano_query(mode="read")` serves in one call.
pub const MCP_READ_MAX_LINES: u32 = 500;

/// Context lines kept above and below each callsite when slicing huge bodies.
pub const CALLSITE_CONTEXT_LINES: usize = 12;

/// Wire output format mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireFormat {
    /// Lossless Compact-Tree Pipe Mode (`PATHS: @1=...`, `@1/file.rs:10-42`).
    #[default]
    Tree,
    /// Standard unencoded Markdown with full paths and fenced code blocks (`--format raw`).
    Raw,
    /// Human TTY mode with clickable OSC-8 links and WCAG AA ANSI colors.
    Tty,
}

/// TTY styling toggles (respects `NO_COLOR` / `TERM=dumb`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtyStyle {
    pub color: bool,
    pub osc8: bool,
}

impl Default for TtyStyle {
    fn default() -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some()
            || std::env::var("TERM").is_ok_and(|t| t == "dumb");
        Self {
            color: !no_color,
            osc8: !no_color,
        }
    }
}

/// What one session already received of one symbol body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeenEntry {
    /// Hash of the full body text, its path and its line span at the time it was emitted.
    pub body_hash: u64,
    /// Emitted 1-based inclusive line ranges: sorted, merged, never touching each other.
    pub covered_ranges: Vec<(u32, u32)>,
}

impl SeenEntry {
    /// True when every line of every range in `planned` was already emitted.
    #[must_use]
    pub fn covers_all(&self, planned: &[(u32, u32)]) -> bool {
        planned.iter().all(|&(lo, hi)| {
            self.covered_ranges
                .iter()
                .any(|&(have_lo, have_hi)| have_lo <= lo && hi <= have_hi)
        })
    }

    fn add_ranges(&mut self, emitted: &[(u32, u32)]) {
        self.covered_ranges.extend_from_slice(emitted);
        self.covered_ranges = merge_ranges(std::mem::take(&mut self.covered_ranges));
    }
}

/// Sort `ranges` and join the ones that overlap or touch.
fn merge_ranges(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    ranges.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (lo, hi) in ranges {
        match merged.last_mut() {
            Some(last) if lo <= last.1.saturating_add(1) => last.1 = last.1.max(hi),
            _ => merged.push((lo, hi)),
        }
    }
    merged
}

/// Session-scoped deduplication state compressing already-emitted bodies at the
/// same `snapshot_epoch` into 1-line `@seen` pointers.
///
/// The epoch alone cannot prove that a body is unchanged, because an incremental sync raises
/// only `delta_seq`. Each entry therefore carries a content hash and the line ranges sent.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SeenSession {
    pub epoch: u64,
    pub seen_entries: HashMap<NodeId, SeenEntry>,
    /// Epoch that `@seen` lines print, for a caller with epoch tokens of its own: a number or a
    /// session name. `None` prints [`Self::epoch`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_epoch: Option<String>,
}

impl SeenSession {
    #[must_use]
    pub fn new(epoch: u64) -> Self {
        Self {
            epoch,
            seen_entries: HashMap::new(),
            display_epoch: None,
        }
    }

    /// True when the session holds this exact body and every line in `planned`.
    #[must_use]
    pub fn has_seen(&self, nid: NodeId, body_hash: u64, planned: &[(u32, u32)]) -> bool {
        !planned.is_empty()
            && self
                .seen_entries
                .get(&nid)
                .is_some_and(|e| e.body_hash == body_hash && e.covers_all(planned))
    }

    /// Record emitted line ranges of a body. Ranges of an older version of it are dropped.
    pub fn record(&mut self, nid: NodeId, body_hash: u64, emitted: &[(u32, u32)]) {
        if emitted.is_empty() {
            return;
        }
        let entry = self.seen_entries.entry(nid).or_default();
        if entry.body_hash != body_hash {
            entry.body_hash = body_hash;
            entry.covered_ranges.clear();
        }
        entry.add_ranges(emitted);
    }

    /// Reset tracked symbols if the snapshot epoch advanced.
    pub fn sync_epoch(&mut self, current_epoch: u64) {
        if self.epoch != current_epoch {
            self.epoch = current_epoch;
            self.seen_entries.clear();
        }
    }
}

/// Which interface the "omitted lines" hint must name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReadHint {
    /// `pano find <file> --lines <start>..<end>`
    #[default]
    Cli,
    /// `pano_query(query="<file>", mode="read", offset=<start>, limit=<count>)`
    Mcp,
}

/// Configuration for [`pack_find_result`].
#[derive(Debug, Clone)]
pub struct KnapsackOptions {
    pub max_chars: usize,
    pub format: WireFormat,
    pub tty: TtyStyle,
    pub slice_threshold_lines: usize,
    pub callsite_context_lines: usize,
    pub read_hint: ReadHint,
    /// Replace bodies already in the [`SeenSession`] with `@seen` pointers. When false, the
    /// session only records what this call emits.
    pub compress_seen: bool,
    /// Optional prefix-mapped worktree overlay (`(prefix, wt_root)`) and base root for OSC-8 links.
    pub osc8_mapper: Option<pano_storage::DualRootMapper>,
}

impl Default for KnapsackOptions {
    fn default() -> Self {
        Self {
            max_chars: DEFAULT_MAX_CHARS,
            format: WireFormat::Tree,
            tty: TtyStyle {
                color: true,
                osc8: true,
            },
            slice_threshold_lines: CALLSITE_SLICE_THRESHOLD,
            callsite_context_lines: CALLSITE_CONTEXT_LINES,
            read_hint: ReadHint::Cli,
            compress_seen: true,
            osc8_mapper: None,
        }
    }
}

/// Rendered output + per-tier budget telemetry returned by [`pack_find_result`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnapsackOutput {
    pub text: String,
    pub total_chars: usize,
    pub max_chars: usize,
    pub tier1_chars: usize,
    pub tier2_chars: usize,
    pub tier3_chars: usize,
    pub tier4_chars: usize,
    pub bodies_included: usize,
    pub bodies_sliced: usize,
    pub bodies_seen_deduped: usize,
    pub overflow_count: usize,
    pub truncated: bool,
}

/// 1-based directory prefix table (`PATHS: @1=dir/a @2=dir/b`).
#[derive(Debug, Clone, Default)]
pub struct PathLegend {
    dir_to_alias: HashMap<String, usize>,
    entries: Vec<(usize, String)>,
}

impl PathLegend {
    /// Build a deterministic 1-based directory legend from a sequence of relative paths.
    #[must_use]
    pub fn build<'a>(paths: impl IntoIterator<Item = &'a str>) -> Self {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for p in paths {
            if let Some((dir, _)) = p.rsplit_once('/') {
                if !dir.is_empty() {
                    *counts.entry(dir.to_string()).or_insert(0) += 1;
                }
            }
        }
        let mut ranked: Vec<(String, usize)> = counts.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        let mut dir_to_alias = HashMap::new();
        let mut entries = Vec::new();
        for (idx, (dir, _)) in ranked.into_iter().enumerate() {
            let alias = idx + 1;
            dir_to_alias.insert(dir.clone(), alias);
            entries.push((alias, dir));
        }
        Self {
            dir_to_alias,
            entries,
        }
    }

    /// Build a compact shared-prefix directory legend (up to `max_aliases` prefixes of length >= 5)
    /// that maximizes net byte savings under longest-prefix matching (`@N/subpath/file`).
    #[must_use]
    pub fn build_prefix_legend<'a>(
        paths: impl IntoIterator<Item = &'a str>,
        max_aliases: usize,
    ) -> Self {
        let mut dir_counts: BTreeMap<String, usize> = BTreeMap::new();
        for p in paths {
            if let Some((dir, _)) = p.rsplit_once('/') {
                if !dir.is_empty() {
                    *dir_counts.entry(dir.to_string()).or_insert(0) += 1;
                }
            }
        }
        let dirs: Vec<(String, usize)> = dir_counts.into_iter().collect();
        if dirs.is_empty() || max_aliases == 0 {
            return Self::default();
        }
        let mut candidate_hits: BTreeMap<String, usize> = BTreeMap::new();
        for (dir, cnt) in &dirs {
            let parts: Vec<&str> = dir.split('/').collect();
            let mut acc = String::new();
            for (idx, part) in parts.iter().enumerate() {
                if idx > 0 {
                    acc.push('/');
                }
                acc.push_str(part);
                if acc.len() >= 5 {
                    *candidate_hits.entry(acc.clone()).or_insert(0) += *cnt;
                }
            }
        }
        let candidates: Vec<String> = candidate_hits
            .into_iter()
            .filter(|(_, hits)| *hits >= 2)
            .map(|(pref, _)| pref)
            .collect();
        if candidates.is_empty() {
            return Self::default();
        }

        let compact_dir_len = |dir: &str, chosen: &[(String, usize)]| -> usize {
            let mut best = dir.len();
            for (pref, alias_width) in chosen {
                if dir == pref {
                    best = best.min(*alias_width);
                } else if dir.starts_with(pref.as_str())
                    && dir.as_bytes().get(pref.len()) == Some(&b'/')
                {
                    best = best.min(*alias_width + (dir.len() - pref.len()));
                }
            }
            best
        };

        let mut chosen: Vec<(String, usize)> = Vec::new();
        for step in 0..max_aliases {
            let alias_width = if step + 1 >= 10 { 3 } else { 2 };
            let cur_total: usize = dirs
                .iter()
                .map(|(d, cnt)| compact_dir_len(d, &chosen) * cnt)
                .sum();
            let mut best_pref: Option<&String> = None;
            let mut best_gain: usize = 0;
            for pref in &candidates {
                if chosen.iter().any(|(c, _)| c == pref) {
                    continue;
                }
                let def_cost = pref.len() + alias_width + 2 + if chosen.is_empty() { 7 } else { 0 };
                let mut next_total = 0usize;
                for (d, cnt) in &dirs {
                    let base = compact_dir_len(d, &chosen);
                    let with_pref = if d == pref {
                        alias_width
                    } else if d.starts_with(pref.as_str())
                        && d.as_bytes().get(pref.len()) == Some(&b'/')
                    {
                        alias_width + (d.len() - pref.len())
                    } else {
                        base
                    };
                    next_total += base.min(with_pref) * cnt;
                }
                if cur_total > next_total + def_cost {
                    let gain = cur_total - next_total - def_cost;
                    if gain > best_gain {
                        best_gain = gain;
                        best_pref = Some(pref);
                    }
                }
            }
            if let Some(pref) = best_pref {
                chosen.push((pref.clone(), alias_width));
            } else {
                break;
            }
        }

        let mut dir_to_alias = HashMap::new();
        let mut entries = Vec::new();
        for (idx, (dir, _)) in chosen.into_iter().enumerate() {
            let alias = idx + 1;
            dir_to_alias.insert(dir.clone(), alias);
            entries.push((alias, dir));
        }
        Self {
            dir_to_alias,
            entries,
        }
    }

    /// Format a relative file path using `@N/basename` when its directory is in the legend.
    #[must_use]
    pub fn compact(&self, rel_path: &str) -> String {
        if let Some((dir, file)) = rel_path.rsplit_once('/') {
            if let Some(&alias) = self.dir_to_alias.get(dir) {
                return format!("@{alias}/{file}");
            }
        }
        rel_path.to_string()
    }

    /// Format a relative file path by substituting the longest matching directory prefix in the
    /// legend (`@N/subpath/file`).
    #[must_use]
    pub fn compact_prefix(&self, rel_path: &str) -> String {
        let mut best: Option<(usize, usize)> = None;
        for (alias, dir) in &self.entries {
            if rel_path.starts_with(dir.as_str())
                && rel_path.as_bytes().get(dir.len()) == Some(&b'/')
                && best.is_none_or(|(_, best_len)| dir.len() > best_len)
            {
                best = Some((*alias, dir.len()));
            }
        }
        if let Some((alias, dir_len)) = best {
            return format!("@{alias}/{}", &rel_path[dir_len + 1..]);
        }
        rel_path.to_string()
    }

    /// Format the `PATHS: @1=... @2=...` header line (empty if no directories exist).
    #[must_use]
    pub fn render_header(&self) -> String {
        if self.entries.is_empty() {
            return String::new();
        }
        let parts: Vec<String> = self
            .entries
            .iter()
            .map(|(n, dir)| format!("@{n}={dir}"))
            .collect();
        format!("PATHS: {}\n", parts.join(" "))
    }

    #[must_use]
    pub fn entries(&self) -> &[(usize, String)] {
        &self.entries
    }

    /// Prune unused directories from this legend using ONLY the aliases actually referenced
    /// on non-code lines of `body`, inline singleton directories (`count == 1`) whenever at
    /// least one repeated directory (`count >= 2`) exists, renumber strictly `1..=K`, and
    /// rewrite all non-code `@N/` references in `body` to match.
    ///
    /// Verbatim source code lines (`"  <digits>\t..."`) are never inspected or modified.
    #[must_use]
    pub fn prune_and_renumber(&self, body: &str) -> (Self, String) {
        self.prune_and_renumber_inner(body, false)
    }

    /// Like [`Self::prune_and_renumber`], keeping only directories whose alias saves strictly
    /// more bytes than its `PATHS: @N=<dir>` definition costs (inlining short or infrequent
    /// directories so `PATHS:` never wastes bytes).
    #[must_use]
    pub fn prune_and_renumber_profitable(&self, body: &str) -> (Self, String) {
        self.prune_and_renumber_inner(body, true)
    }

    fn prune_and_renumber_inner(
        &self,
        body: &str,
        profitable_only: bool,
    ) -> (Self, String) {
        if self.entries.is_empty() {
            return (self.clone(), body.to_string());
        }
        let max_alias = self.entries.len();
        let mut ref_counts: HashMap<usize, usize> = HashMap::new();

        for line in body.split_inclusive('\n') {
            if is_verbatim_code_line(line) {
                continue;
            }
            for_each_alias_span(line, max_alias, |_start, _end, alias| {
                *ref_counts.entry(alias).or_insert(0) += 1;
            });
        }

        if ref_counts.is_empty() {
            return (Self::default(), body.to_string());
        }

        let has_repeated = ref_counts.values().any(|&c| c >= 2);
        let min_keep = if has_repeated { 2usize } else { 1usize };

        let mut kept: Vec<(usize, String, usize)> = Vec::new();
        let mut inline_dirs: HashMap<usize, &str> = HashMap::new();
        for (old_alias, dir) in &self.entries {
            let cnt = ref_counts.get(old_alias).copied().unwrap_or(0);
            let keep = if profitable_only {
                cnt >= 2 && dir.len() >= 5 && (dir.len() - 2) * cnt > dir.len() + 10
            } else {
                cnt >= min_keep
            };
            if keep {
                kept.push((*old_alias, dir.clone(), cnt));
            } else if cnt > 0 {
                inline_dirs.insert(*old_alias, dir.as_str());
            }
        }
        // Rank surviving directories by rendered reference frequency desc, then path asc.
        kept.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.1.cmp(&b.1)));

        let mut remap: HashMap<usize, usize> = HashMap::with_capacity(kept.len());
        let mut dir_to_alias = HashMap::with_capacity(kept.len());
        let mut entries = Vec::with_capacity(kept.len());
        for (idx, (old_alias, dir, _)) in kept.into_iter().enumerate() {
            let new_alias = idx + 1;
            remap.insert(old_alias, new_alias);
            dir_to_alias.insert(dir.clone(), new_alias);
            entries.push((new_alias, dir));
        }

        let mut rewritten = String::with_capacity(body.len());
        for line in body.split_inclusive('\n') {
            if is_verbatim_code_line(line) {
                rewritten.push_str(line);
                continue;
            }
            let mut cursor = 0usize;
            for_each_alias_span(line, max_alias, |start, end, old_alias| {
                rewritten.push_str(&line[cursor..start]);
                if let Some(&new_alias) = remap.get(&old_alias) {
                    rewritten.push('@');
                    rewritten.push_str(&new_alias.to_string());
                    rewritten.push('/');
                } else if let Some(dir) = inline_dirs.get(&old_alias) {
                    rewritten.push_str(dir);
                    rewritten.push('/');
                } else {
                    rewritten.push_str(&line[start..end]);
                }
                cursor = end;
            });
            rewritten.push_str(&line[cursor..]);
        }

        (
            Self {
                dir_to_alias,
                entries,
            },
            rewritten,
        )
    }
}

/// True iff `line` is a verbatim `SRC:` source line (`"  <line_no>\t..."`).
fn is_verbatim_code_line(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("  ") else {
        return false;
    };
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    digits > 0 && rest.as_bytes().get(digits) == Some(&b'\t')
}

/// Invoke `cb(start_byte, end_byte_after_slash, alias_num)` for every `@<digits>/` legend
/// alias token in `line` (preceded by start-of-line, whitespace, `(`, `,`, or `[`).
fn for_each_alias_span(line: &str, max_alias: usize, mut cb: impl FnMut(usize, usize, usize)) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let boundary_ok = i == 0
                || matches!(bytes[i - 1], b' ' | b'\t' | b'(' | b',' | b'[');
            if boundary_ok {
                let mut j = i + 1;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                if j > i + 1
                    && j < bytes.len()
                    && bytes[j] == b'/'
                    && let Ok(num) = line[i + 1..j].parse::<usize>()
                    && (1..=max_alias).contains(&num)
                {
                    cb(i, j + 1, num);
                    i = j + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
}

/// Pack and render a [`FindResult`] under the 4-Tier Body-First Knapsack.
#[must_use]
pub fn pack_find_result(
    engine: &QueryEngine,
    result: &FindResult,
    opts: &KnapsackOptions,
    mut seen: Option<&mut SeenSession>,
) -> KnapsackOutput {
    let max_chars = opts.max_chars.max(256);
    let epoch = engine.snapshot_epoch();
    if let Some(ref mut sess) = seen {
        sess.sync_epoch(epoch);
    }

    // Collect every path referenced across all sections for the 1-based PATHS legend.
    let mut all_paths: Vec<&str> = Vec::new();
    for m in &result.matches {
        all_paths.push(&m.detail.file_path);
    }
    for f in &result.flows {
        for h in &f.hops {
            all_paths.push(&h.from_file);
            all_paths.push(&h.to_file);
        }
    }
    for nb in &result.neighbors {
        all_paths.push(&nb.file_path);
    }
    for t in &result.affected_tests {
        all_paths.push(&t.file_path);
    }
    for c in &result.contracts {
        for ep in c
            .producers
            .iter()
            .chain(&c.consumers)
            .chain(&c.schemas)
            .chain(&c.migrations)
        {
            all_paths.push(&ep.file_path);
        }
    }
    for b in &result.dynamic_boundaries {
        all_paths.push(&b.file_path);
    }
    let legend = PathLegend::build(all_paths);

    // Tier budget shares: Tier 1 = 55% (expanding up to 70% when Tier 2/3 are small!),
    // Tier 2 = 25%, Tier 3 = 12%, Tier 4 = 8%.
    const MAX_TIER1_MATCHED_TARGETS: usize = 25;
    let t1_budget = (max_chars * 55) / 100;
    let t1_max_budget = (max_chars * 72) / 100;
    let t2_budget = (max_chars * 25) / 100;
    let t3_budget = (max_chars * 12) / 100;
    let t4_budget = max_chars.saturating_sub(t1_budget + t2_budget + t3_budget);

    // ------------------------------------------------------------------------
    // Header + Tier 3 (12% budget): PANO header, PATHS legend, FLOW, BLAST, CONTRACTS, TESTS
    // ------------------------------------------------------------------------
    let header_block = render_header_and_paths(engine, result, &legend, opts);
    // Reserve a realistic compact PATHS estimate during packing so an unpruned legend from
    // 40 neighbors does not artificially starve Tier 1/2/4 before post-render pruning.
    let est_header_len = if opts.format == WireFormat::Tree {
        let paths_len = legend.render_header().len();
        header_block
            .len()
            .saturating_sub(paths_len)
            .saturating_add(paths_len.min(512))
    } else {
        header_block.len()
    };
    let tier3_max = if max_chars > DEFAULT_MAX_CHARS {
        (max_chars * 35) / 100
    } else {
        2400
    };
    let tier3_budget = if result.flows.len() > 4 {
        t3_budget.max((max_chars * 22) / 100).clamp(800, tier3_max.max(2400))
    } else {
        t3_budget.max(400)
    };
    let (tier3_block, tier3_truncated) = render_tier3(
        engine.repo_root(),
        result,
        &legend,
        opts,
        tier3_budget,
    );

    // Pre-measure Tier 2 demand so unused Tier 2 + Tier 3 budget spills into Tier 1 (up to 70%)!
    let tier2_needed = {
        let mut acc = if result.neighbors.is_empty() { 0usize } else { 16usize };
        for nb in &result.neighbors {
            let line = render_neighbor_line(engine.repo_root(), nb, &legend, opts);
            if acc + line.len() > t2_budget {
                break;
            }
            acc += line.len();
        }
        acc += result.matches.len().saturating_sub(3).min(16) * 96;
        acc.min(t2_budget)
    };

    let t3_used = est_header_len + tier3_block.len();
    let t3_spill = t3_budget.saturating_sub(tier3_block.len());
    let t2_spill = t2_budget.saturating_sub(tier2_needed);

    // ------------------------------------------------------------------------
    // Tier 1 (55%..=70%): Body-First targets (up to 12 distinct matches) + flow-spine nodes
    // ------------------------------------------------------------------------
    let quote_helper = QueryQuoteHelper::new(&result.query);
    let mut spine_order: Vec<(NodeDetail, Vec<u32>, bool)> = Vec::new();
    let mut queued_nids: HashSet<NodeId> = HashSet::new();
    let mut overflow_matches: Vec<NodeDetail> = Vec::new();

    // Direct matched symbols first (highest relevance, up to 25 distinct targets).
    // Keep `file_kind == Test` files out of primary non-test `SRC:` promotion unless the query
    // explicitly asks for tests (`W1.2`).
    let allow_test_src = query_requests_tests(&result.query)
        || !result.matches.iter().any(|m| {
            !m.detail.is_test
                && engine.file_kind_for(m.detail.file_id) != crate::bm25f::FileKind::Test
        });
    let mut matched_targets_queued = 0usize;
    for m in &result.matches {
        if queued_nids.insert(m.detail.nid) {
            let is_test_kind = m.detail.is_test
                || engine.file_kind_for(m.detail.file_id) == crate::bm25f::FileKind::Test;
            if (!allow_test_src && is_test_kind) || matched_targets_queued >= MAX_TIER1_MATCHED_TARGETS
            {
                overflow_matches.push(m.detail.clone());
                continue;
            }
            let mut cs = m.matched_lines.clone();
            // Add callsite lines from any flow hops involving this node.
            for f in &result.flows {
                for h in &f.hops {
                    if h.from_nid == m.detail.nid && h.callsite_line > 0 {
                        cs.push(h.callsite_line);
                    }
                }
            }
            spine_order.push((m.detail.clone(), cs, QueryQuoteHelper::is_requested(m)));
            matched_targets_queued += 1;
        }
    }
    // Flow-spine nodes next (so full execution spine has verbatim bodies!).
    for f in &result.flows {
        for &nid in &f.nodes {
            if queued_nids.insert(nid) {
                if let Some(detail) = engine.get_node_detail(nid) {
                    let mut cs = Vec::new();
                    for h in &f.hops {
                        if h.from_nid == nid && h.callsite_line > 0 {
                            cs.push(h.callsite_line);
                        }
                    }
                    spine_order.push((detail, cs, false));
                }
            }
        }
    }

    // A broad question about a type also needs the methods that work through its function fields.
    if !quote_helper.focused {
        if let Some(lead) = result.matches.first() {
            let seams = field_call_sites(engine, &lead.detail, &result.query);
            for (at, (detail, lines)) in seams.into_iter().enumerate() {
                queued_nids.insert(detail.nid);
                overflow_matches.retain(|d| d.nid != detail.nid);
                spine_order.retain(|(d, _, _)| d.nid != detail.nid);
                let at = (3 + at).min(spine_order.len());
                spine_order.insert(at, (detail, lines, true));
            }
        }
    }

    // Hoist any small enclosing non-File container ahead of its strictly enclosed children in
    // `spine_order` so the container prints once in full and its matched methods collapse into
    // `Also matched in the bodies above` with zero duplicated source lines.
    let mut i = 1usize;
    while i < spine_order.len() {
        let d = &spine_order[i].0;
        let span_lines = d.end_line.saturating_sub(d.start_line) as usize;
        if d.kind != pano_core::NodeKind::File && span_lines <= opts.slice_threshold_lines {
            if let Some(first_child) = (0..i).find(|&j| {
                let c = &spine_order[j].0;
                c.file_id == d.file_id
                    && d.start_line <= c.start_line
                    && c.end_line <= d.end_line
                    && (d.start_line < c.start_line || c.end_line < d.end_line)
            }) {
                let item = spine_order.remove(i);
                spine_order.insert(first_child, item);
                continue;
            }
        }
        i += 1;
    }

    // Effective Tier 1 ceiling respecting total `max_chars` (55% base, expanding up to 70%
    // when Tier 2/3 are small, while keeping room for Tier 2 & Tier 4).
    let t1_expanded = (t1_budget + t3_spill + t2_spill).min(t1_max_budget);
    let t1_ceiling = max_chars.saturating_sub(t3_used + tier2_needed + 256);
    let effective_t1_budget = t1_expanded
        .min(t1_ceiling)
        .max(t1_budget.min(max_chars.saturating_sub(t3_used + 256)));
    let mut tier1_buf = String::new();
    let mut bodies_included = 0usize;
    let mut bodies_sliced = 0usize;
    let mut bodies_seen_deduped = 0usize;
    let mut emitted_bodies: Vec<EmittedBody> = Vec::new();

    if !spine_order.is_empty() {
        // Detect whether `max_chars` will actually truncate `spine_order` across multiple files.
        // STRICTLY when `max_chars` truncates (leaving unbounded/non-truncated output 100% lossless):
        //   1. Allocate slots across top distinct files using Sainte-Laguë divisors (1, 3, 5, 7, ...),
        //   2. Emit compact 1-line declaration headers (`DECL:`) across top distinct files FIRST,
        //   3. Enforce per-file full-body soft cap of 2 symbols in `SRC:`.
        let mut distinct_files: Vec<FileId> = Vec::new();
        let mut est_total_bytes = 0usize;
        for (d, _, _) in &spine_order {
            if !distinct_files.contains(&d.file_id) {
                distinct_files.push(d.file_id);
            }
            let est_lines = (d.end_line.saturating_sub(d.start_line) as usize + 1)
                .min(opts.slice_threshold_lines);
            est_total_bytes += est_lines * 44 + 72;
        }
        let bounded_sainte_lague = opts.max_chars < DEFAULT_MAX_CHARS
            && distinct_files.len() >= 2
            && est_total_bytes > effective_t1_budget
            && effective_t1_budget >= 400;

        if bounded_sainte_lague {
            let compact_decl_line = |raw: &str| -> String {
                let mut collapsed = String::with_capacity(raw.len().min(168));
                let mut prev_ws = false;
                for ch in raw.trim().chars() {
                    if ch.is_whitespace() {
                        if !prev_ws {
                            collapsed.push(' ');
                            prev_ws = true;
                        }
                    } else {
                        collapsed.push(ch);
                        prev_ws = false;
                    }
                }
                const MAX_DECL_LINE_CHARS: usize = 160;
                if collapsed.chars().count() > MAX_DECL_LINE_CHARS {
                    let cut: String = collapsed.chars().take(MAX_DECL_LINE_CHARS - 3).collect();
                    format!("  {cut}...\n")
                } else {
                    format!("  {collapsed}\n")
                }
            };
            spine_order = order_sainte_lague(spine_order);
            let decl_cap = (effective_t1_budget / 2).min(950);
            let decl_header = match opts.format {
                WireFormat::Tree => "DECL:\n",
                WireFormat::Raw => "## Declarations\n\n",
                WireFormat::Tty => {
                    if opts.tty.color {
                        "\x1b[1;36mDECL:\x1b[0m\n"
                    } else {
                        "DECL:\n"
                    }
                }
            };
            let mut decl_buf = String::from(decl_header);
            let mut decl_nids_seen: HashSet<NodeId> = HashSet::new();
            let mut decl_file_counts: HashMap<FileId, usize> = HashMap::new();
            // Pass 1: 1 leading declaration per distinct file (up to 6 distinct files).
            for (det, _, _) in &spine_order {
                if decl_file_counts.len() >= 6 {
                    break;
                }
                if decl_file_counts.contains_key(&det.file_id) {
                    continue;
                }
                let line = compact_decl_line(&render_outline_detail_line(engine, det, &legend, opts));
                if decl_buf.len() + line.len() <= decl_cap || decl_nids_seen.len() < 5 {
                    decl_buf.push_str(&line);
                    decl_nids_seen.insert(det.nid);
                    *decl_file_counts.entry(det.file_id).or_insert(0) += 1;
                }
            }
            // Pass 2: include explicitly requested co-located declarations (up to 2 per file) while budget remains.
            for (det, _, requested) in &spine_order {
                if !*requested || decl_nids_seen.contains(&det.nid) {
                    continue;
                }
                if *decl_file_counts.get(&det.file_id).unwrap_or(&0) >= 2 {
                    continue;
                }
                let line = compact_decl_line(&render_outline_detail_line(engine, det, &legend, opts));
                if decl_buf.len() + line.len() <= decl_cap {
                    decl_buf.push_str(&line);
                    decl_nids_seen.insert(det.nid);
                    *decl_file_counts.entry(det.file_id).or_insert(0) += 1;
                }
            }
            if decl_buf.len() > decl_header.len() {
                tier1_buf.push_str(&decl_buf);
            }
        }

        let src_header = match opts.format {
            WireFormat::Tree => "SRC:\n",
            WireFormat::Raw => "## Source\n\n",
            WireFormat::Tty => {
                if opts.tty.color {
                    "\x1b[1;36mSRC:\x1b[0m\n"
                } else {
                    "SRC:\n"
                }
            }
        };
        tier1_buf.push_str(src_header);

        let total_spine = spine_order.len();
        // The query names one symbol and one match is that symbol.
        let names_one_symbol = quote_helper.focused
            && (total_spine <= TOP_RANK_COUNT
                || spine_order.iter().filter(|(_, _, requested)| *requested).count() == 1);
        let single_body_cap = if bounded_sainte_lague {
            let rem = effective_t1_budget.saturating_sub(tier1_buf.len());
            (rem * 45 / 100).max(400)
        } else if total_spine >= 3 {
            (effective_t1_budget * 40 / 100).max(1600)
        } else {
            effective_t1_budget
        };
        // Bodies printed whole so far: `(file, first line, last line)`.
        let mut emitted_full_spans: Vec<(FileId, u32, u32)> = Vec::new();
        // Merged line ranges already emitted in `SRC:` per file (full AND sliced) for AST overlap dedup.
        let mut emitted_line_ranges: HashMap<FileId, Vec<(u32, u32)>> = HashMap::new();
        // Per-file full-body count under bounded Sainte-Laguë packing (soft cap = 2).
        let mut per_file_bodies: HashMap<FileId, usize> = HashMap::new();
        // Matches whose lines a body above already prints.
        let mut included: Vec<(NodeDetail, SymbolBody)> = Vec::new();
        let mut whole_large_bodies_used = 0usize;
        for (idx, (detail, callsites, requested)) in spine_order.into_iter().enumerate() {
            if bounded_sainte_lague && *per_file_bodies.get(&detail.file_id).unwrap_or(&0) >= 2 {
                overflow_matches.push(detail);
                continue;
            }
            let body = SymbolBody::load(engine, &detail, &legend, opts);

            // AST-block overlap dedup: a child or overlapping AST span whose source lines
            // were already printed above needs no second copy of its lines.
            let parent = emitted_full_spans.iter().find(|(fid, lo, hi)| {
                *fid == detail.file_id && *lo <= detail.start_line && body.last_line <= *hi
            });
            if parent.is_some()
                || is_span_covered(
                    &emitted_line_ranges,
                    detail.file_id,
                    detail.start_line,
                    body.last_line,
                )
            {
                included.push((detail, body));
                continue;
            }
            // A whole-file node arriving after its own symbols were already printed is skipped
            // ONLY when 100% of its non-blank, non-comment, non-`package` lines were already
            // printed verbatim in `emitted_full_spans` (lossless deduplication).
            if detail.kind == pano_core::NodeKind::File
                && !body.lines.is_empty()
                && emitted_full_spans
                    .iter()
                    .any(|(fid, _, _)| *fid == detail.file_id)
                && body.lines.iter().all(|(ln, txt)| {
                    let t = txt.trim();
                    t.is_empty()
                        || t.starts_with("package ")
                        || t.starts_with("//")
                        || emitted_full_spans.iter().any(|(fid, lo, hi)| {
                            *fid == detail.file_id && *lo <= *ln && *ln <= *hi
                        })
                })
            {
                overflow_matches.push(detail);
                continue;
            }

            let quoted = quote_helper.quoted_lines(&body.lines);
            let selected = body.select(&callsites, &quoted, opts.slice_threshold_lines, opts);
            // A body past the slice threshold or the per-body cap prints whole only while the
            // top-rank exemption lasts. Smaller bodies never use it up.
            let is_only_function = idx == 0
                && names_one_symbol
                && (requested || total_spine <= TOP_RANK_COUNT)
                && !is_type(detail.kind)
                && detail.kind != pano_core::NodeKind::File;
            let (max_lines, max_chars) = if is_only_function {
                (FOCUSED_MAX_LINES, FOCUSED_MAX_CHARS)
            } else {
                (TOP_RANK_MAX_LINES, TOP_RANK_MAX_CHARS)
            };
            // A caller that asks for more than the default wants longer bodies too.
            let scaled = |cap: usize| cap * opts.max_chars.max(DEFAULT_MAX_CHARS) / DEFAULT_MAX_CHARS;
            let (max_lines, max_chars) = (scaled(max_lines), scaled(max_chars));
            let whole_large_body = if whole_large_bodies_used < TOP_RANK_COUNT
                && (selected.sliced || selected.text.len() > single_body_cap)
            {
                let allowed = if idx == 0 || total_spine <= TOP_RANK_COUNT {
                    effective_t1_budget
                } else {
                    effective_t1_budget * TOP_RANK_SHARE_PERCENT / 100
                };
                Some(body.select(
                    &callsites,
                    &quoted,
                    opts.slice_threshold_lines.max(max_lines),
                    opts,
                ))
                .filter(|whole| {
                    !whole.sliced
                        && whole.text.len() <= max_chars
                        && tier1_buf.len() + whole.text.len() <= allowed
                })
            } else {
                None
            };
            let used_exemption = whole_large_body.is_some();
            // Prevent one oversized container/class (e.g. a 5,000-line app class) from
            // monopolizing all of Tier 1 and starving the remaining matched targets.
            // Invariant: NEVER drop the primary (idx == 0) target body! It is shortened to the
            // whole remaining Tier 1 instead.
            let body_cap = if idx == 0 {
                let avail = effective_t1_budget.saturating_sub(tier1_buf.len());
                single_body_cap.min(avail.max(200))
            } else {
                single_body_cap
            };
            let rendered = match whole_large_body {
                Some(whole) => whole,
                None if is_only_function && selected.sliced => {
                    let cap = body_cap.min(max_chars);
                    body.clamp(body.extend_head(selected, max_lines, cap, opts), cap, opts)
                }
                None => body.clamp(selected, body_cap, opts),
            };

            // Session `@seen` dedup: only when the session holds this exact text and every line
            // this call would print.
            if opts.compress_seen
                && seen.as_deref().is_some_and(|sess| {
                    sess.epoch == epoch
                        && sess.has_seen(detail.nid, body.hash, &shown_ranges(&rendered.rows))
                })
            {
                let shown_epoch = seen
                    .as_deref()
                    .and_then(|sess| sess.display_epoch.clone())
                    .unwrap_or_else(|| epoch.to_string());
                let line =
                    render_seen_pointer(engine.repo_root(), &detail, &shown_epoch, &legend, opts);
                if tier1_buf.len() + line.len() <= effective_t1_budget || idx == 0 {
                    tier1_buf.push_str(&line);
                    bodies_seen_deduped += 1;
                } else {
                    overflow_matches.push(detail);
                }
                continue;
            }

            if idx == 0 || tier1_buf.len() + rendered.text.len() <= effective_t1_budget {
                bodies_included += 1;
                *per_file_bodies.entry(detail.file_id).or_insert(0) += 1;
                if rendered.sliced {
                    bodies_sliced += 1;
                } else {
                    emitted_full_spans.push((
                        detail.file_id,
                        body.first_line,
                        body.last_line,
                    ));
                }
                let shown_now = shown_ranges(&rendered.rows);
                if !shown_now.is_empty() {
                    let entry = emitted_line_ranges.entry(detail.file_id).or_default();
                    entry.extend(shown_now);
                    *entry = merge_ranges(std::mem::take(entry));
                }
                if used_exemption {
                    whole_large_bodies_used += 1;
                }
                emitted_bodies.push(EmittedBody {
                    nid: detail.nid,
                    body_hash: body.hash,
                    first_line: count_lines(&tier1_buf),
                    rows: rendered.rows,
                    body,
                });
                tier1_buf.push_str(&rendered.text);
            } else {
                overflow_matches.push(detail);
            }
        }
        if !included.is_empty() {
            let names: Vec<String> = included
                .iter()
                .map(|(d, _)| format!("{}:{}", d.qualified_name, d.start_line))
                .collect();
            let line = format!("  Also matched in the bodies above: {}\n", names.join(", "));
            if tier1_buf.len() + line.len() <= effective_t1_budget {
                let first_line = count_lines(&tier1_buf);
                tier1_buf.push_str(&line);
                emitted_bodies.extend(included.into_iter().map(|(detail, body)| EmittedBody {
                    nid: detail.nid,
                    body_hash: body.hash,
                    first_line,
                    rows: vec![RowSpan::Shown(body.first_line, body.last_line)],
                    body,
                }));
            } else {
                overflow_matches.extend(included.into_iter().map(|(detail, _)| detail));
            }
        }
    }

    // ------------------------------------------------------------------------
    // Tier 2 (25% budget, expanding into unused Tier-1 budget when SRC is compact):
    // 1-line typed signatures + file:line spans of 1-hop neighbors, followed by concise
    // structural outlines of the top matched files so sibling methods/fields/types in the
    // matched modules are immediately visible without wasting budget.
    let mut tier2_buf = String::new();
    let mut overflow_neighbors: Vec<&ImpactedSymbol> = Vec::new();
    let used_so_far = est_header_len + tier3_block.len() + tier1_buf.len();
    let remaining_for_t2_t4 = max_chars.saturating_sub(used_so_far);
    let t1_unused = t1_budget.saturating_sub(tier1_buf.len());
    let t2_expanded = (t2_budget + t1_unused * 3 / 4).min((max_chars * 45) / 100);
    let effective_t2_budget =
        t2_expanded.min(remaining_for_t2_t4.saturating_sub(t4_budget.min(remaining_for_t2_t4 / 4)));

    // Collect concise file-outline siblings for the top 6 matched files (excluding symbols
    // already rendered in Tier 1 or Tier 2 neighbors).
    let mut outlined_nids: HashSet<NodeId> = queued_nids.clone();
    let mut file_outline_items: Vec<NodeDetail> = Vec::new();
    {
        let mut seen_files: Vec<FileId> = Vec::new();
        for m in &result.matches {
            if !seen_files.contains(&m.detail.file_id) {
                seen_files.push(m.detail.file_id);
                if seen_files.len() >= 6 {
                    break;
                }
            }
        }
        let query_words = query_content_words(&result.query);
        let matched_containers: HashSet<String> = result
            .matches
            .iter()
            .take(12)
            .filter(|m| is_type(m.detail.kind))
            .map(|m| m.detail.name.to_ascii_lowercase())
            .collect();
        let nb_nids: HashSet<NodeId> = result.neighbors.iter().map(|n| n.nid).collect();
        let mut per_file_lists: Vec<Vec<NodeDetail>> = Vec::with_capacity(seen_files.len());
        let per_file_defs_cap = if seen_files.len() <= 2 { 48 } else { 32 };
        for fid in seen_files {
            let is_go_file = engine
                .file_entry(fid)
                .is_some_and(|f| f.path.ends_with(".go"));
            // Rank definitions in each matched file: public/exported before private,
            // query-matching (name or docstring) or methods of a primary matched class first,
            // active types & functions before zero-centrality helper classes, then inbound
            // centrality. Preserve up to 6 struct/class fields so key fields aren't starved.
            let mut defs: Vec<(u8, u8, u8, usize, u32, NodeId)> = Vec::new();
            let mut fields: Vec<(u8, usize, u32, NodeId)> = Vec::new();
            for nid in engine.nodes_in_file_fast(fid, 400) {
                if outlined_nids.contains(&nid) || nb_nids.contains(&nid) {
                    continue;
                }
                let Some(rec) = engine.get_node(nid) else {
                    continue;
                };
                if matches!(
                    rec.kind,
                    pano_core::NodeKind::File
                        | pano_core::NodeKind::Import
                        | pano_core::NodeKind::Export
                        | pano_core::NodeKind::Parameter
                        | pano_core::NodeKind::Route
                ) || rec.name.starts_with("__")
                {
                    continue;
                }
                let name_matches_q = !query_words.is_empty()
                    && (query_words.contains(&rec.name.to_ascii_lowercase())
                        || crate::rank_signals::split_identifier_words_ordered(&rec.name)
                            .iter()
                            .any(|w| query_words.contains(&crate::rank_signals::light_stem(w))));
                let doc_matches_q = !name_matches_q
                    && !query_words.is_empty()
                    && engine
                        .get_node_detail(nid)
                        .and_then(|d| d.docstring)
                        .is_some_and(|doc| {
                            doc.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                                .filter(|w| w.len() >= 3)
                                .any(|w| {
                                    query_words.contains(&w.to_ascii_lowercase())
                                        || query_words.contains(&crate::rank_signals::light_stem(w))
                                })
                        });
                let owned_by_primary_class = matches!(
                    rec.kind,
                    pano_core::NodeKind::Method | pano_core::NodeKind::Function
                ) && rec
                    .qualified_name
                    .rsplit_once("::")
                    .or_else(|| rec.qualified_name.rsplit_once('.'))
                    .is_some_and(|(owner, _)| {
                        let leaf = owner.rsplit("::").next().unwrap_or(owner);
                        matched_containers.contains(&leaf.to_ascii_lowercase())
                    });
                let is_private = rec.name.starts_with('_')
                    || (is_go_file
                        && (rec.flags & pano_storage::cg_format::NODE_FLAG_EXPORTED) == 0
                        && !rec.name.chars().next().is_some_and(|c| c.is_ascii_uppercase()));
                let not_exported = u8::from(is_private);
                let in_deg = engine.reverse_neighbors(nid).len();
                let q_tier = if name_matches_q {
                    0u8
                } else if doc_matches_q {
                    1u8
                } else if owned_by_primary_class {
                    2u8
                } else {
                    3u8
                };
                match rec.kind {
                    pano_core::NodeKind::Class
                    | pano_core::NodeKind::Struct
                    | pano_core::NodeKind::Interface
                    | pano_core::NodeKind::Trait
                    | pano_core::NodeKind::Protocol
                    | pano_core::NodeKind::TypeAlias
                    | pano_core::NodeKind::Enum => {
                        // Active types (referenced or query-matching) lead; zero-caller
                        // auxiliary/exception classes trail behind module functions.
                        let kind_tier = if in_deg > 0 || name_matches_q { 0u8 } else { 2u8 };
                        defs.push((
                            not_exported,
                            q_tier,
                            kind_tier,
                            usize::MAX - in_deg,
                            rec.start_line,
                            nid,
                        ));
                    }
                    pano_core::NodeKind::Function | pano_core::NodeKind::Method => {
                        defs.push((
                            not_exported,
                            q_tier,
                            1u8,
                            usize::MAX - in_deg,
                            rec.start_line,
                            nid,
                        ));
                    }
                    _ => {
                        fields.push((
                            u8::from(!name_matches_q),
                            usize::MAX - in_deg,
                            rec.start_line,
                            nid,
                        ));
                    }
                }
            }
            defs.sort_unstable();
            fields.sort_unstable();
            let mut list = Vec::new();
            let mut push_nid = |nid: NodeId, out: &mut Vec<NodeDetail>| {
                if let Some(det) = engine.get_node_detail(nid) {
                    if !det.is_test {
                        outlined_nids.insert(nid);
                        out.push(det);
                    }
                }
            };
            for (_, _, _, _, _, nid) in defs.iter().take(per_file_defs_cap) {
                push_nid(*nid, &mut list);
            }
            for (_, _, _, nid) in fields.iter().take(6) {
                push_nid(*nid, &mut list);
            }
            if !list.is_empty() {
                per_file_lists.push(list);
            }
        }
        // Relevance-weighted round-robin across top matched files: the primary matched module
        // gets deeper coverage (4 items/pass), secondary files 2.
        let mut cursors = vec![0usize; per_file_lists.len()];
        loop {
            let mut progressed = false;
            for (fi, list) in per_file_lists.iter().enumerate() {
                let step = match fi {
                    0..=2 => 4,
                    _ => 2,
                };
                let end = (cursors[fi] + step).min(list.len());
                if cursors[fi] < end {
                    for det in &list[cursors[fi]..end] {
                        file_outline_items.push(det.clone());
                    }
                    cursors[fi] = end;
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
    }

    let mut remaining_overflow_matches: Vec<NodeDetail> = Vec::new();
    let mut overflow_siblings: Vec<NodeDetail> = Vec::new();
    if (!overflow_matches.is_empty()
        || !result.neighbors.is_empty()
        || !file_outline_items.is_empty())
        && effective_t2_budget > 24
    {
        let mut section = match opts.format {
            WireFormat::Tree => String::from("OUTLINE:\n"),
            WireFormat::Raw => String::from("## Neighbors\n\n"),
            WireFormat::Tty => {
                if opts.tty.color {
                    String::from("\x1b[1;36mOUTLINE:\x1b[0m\n")
                } else {
                    String::from("OUTLINE:\n")
                }
            }
        };
        let mut added = 0usize;
        let mut listed: HashSet<(String, u32)> = HashSet::new();
        // Direct matches that did not fit in Tier 1 `SRC:` come first in `OUTLINE:`.
        let match_budget = if !result.neighbors.is_empty() || !file_outline_items.is_empty() {
            (effective_t2_budget * 2) / 5
        } else {
            effective_t2_budget
        };
        for det in overflow_matches {
            if det.kind == pano_core::NodeKind::File {
                remaining_overflow_matches.push(det);
                continue;
            }
            if !listed.insert((det.file_path.clone(), det.start_line)) {
                continue;
            }
            let line = render_outline_detail_line(engine, &det, &legend, opts);
            if section.len() + line.len() <= match_budget {
                section.push_str(&line);
                added += 1;
            } else {
                remaining_overflow_matches.push(det);
            }
        }
        // Reserve at least 50% of remaining Tier-2 budget for matched-file outlines when present so
        // 1-hop neighbors never crowd out sibling public APIs (`Context::JSON`, `HTTPBearer`).
        let neighbor_budget = if file_outline_items.is_empty() {
            effective_t2_budget
        } else {
            section.len() + effective_t2_budget.saturating_sub(section.len()) / 2
        };
        for nb in &result.neighbors {
            if !listed.insert((nb.file_path.clone(), nb.start_line)) {
                continue;
            }
            let line = render_neighbor_line(engine.repo_root(), nb, &legend, opts);
            if section.len() + line.len() <= neighbor_budget {
                section.push_str(&line);
                added += 1;
            } else {
                overflow_neighbors.push(nb);
            }
        }
        for det in file_outline_items {
            if !listed.insert((det.file_path.clone(), det.start_line)) {
                continue;
            }
            let line = render_outline_detail_line(engine, &det, &legend, opts);
            if section.len() + line.len() <= effective_t2_budget {
                section.push_str(&line);
                added += 1;
            } else {
                overflow_siblings.push(det);
            }
        }
        if added > 0 {
            tier2_buf = section;
        }
    } else {
        remaining_overflow_matches.extend(overflow_matches);
        overflow_siblings.extend(file_outline_items);
        overflow_neighbors.extend(result.neighbors.iter());
    }

    let mut overflow_nodes = remaining_overflow_matches;
    overflow_nodes.extend(overflow_siblings);

    // ------------------------------------------------------------------------
    // Tier 4 (8% budget + remaining): Lossless MORE: overflow pointers + NOTE: dynamic boundaries
    // ------------------------------------------------------------------------
    let mut effective_warnings = result.warnings.clone();
    let has_macro_heavy = result.matches.iter().any(|m| {
        let sym_macro = engine
            .get_node(m.detail.nid)
            .is_some_and(|r| (r.flags & pano_storage::cg_format::NODE_FLAG_MACRO_HEAVY) != 0);
        let file_macro = engine
            .file_node_id(m.detail.file_id)
            .and_then(|fnid| engine.get_node(fnid))
            .is_some_and(|r| (r.flags & pano_storage::cg_format::NODE_FLAG_MACRO_HEAVY) != 0);
        sym_macro || file_macro
    });
    if has_macro_heavy {
        effective_warnings.push(
            "C/C++ macro-heavy file(s) detected; use `rg` fallback for macro-expanded symbols."
                .to_string(),
        );
    }

    let used_before_t4 =
        est_header_len + tier3_block.len() + tier1_buf.len() + tier2_buf.len();
    let effective_t4_budget = max_chars.saturating_sub(used_before_t4);
    let (tier4_buf, overflow_count, truncated) = render_tier4(
        engine.repo_root(),
        &overflow_nodes,
        &overflow_neighbors,
        result.omitted_matches,
        result.omitted_neighbors,
        &result.dynamic_boundaries,
        &effective_warnings,
        &legend,
        opts,
        effective_t4_budget,
    );

    // Canonical wire order: PANO + PATHS -> Tier 3 (FLOW/BLAST/CONTRACTS) -> Tier 1 (SRC)
    // -> Tier 2 (OUTLINE) -> Tier 4 (MORE/NOTE).
    let mut body = String::with_capacity(
        tier3_block.len() + tier1_buf.len() + tier2_buf.len() + tier4_buf.len(),
    );
    body.push_str(&tier3_block);
    body.push_str(&tier1_buf);
    body.push_str(&tier2_buf);
    body.push_str(&tier4_buf);

    // Shorten from the end until header and body fit. A body cut here keeps its recovery command,
    // and only lines that survive count as seen.
    let tier1_offset = count_lines(&tier3_block);
    let mut final_truncated = truncated
        || tier3_truncated
        || result.omitted_flows > 0
        || result.omitted_matches > 0
        || result.omitted_neighbors > 0;
    let (full_legend, full_body) = if opts.format == WireFormat::Tree {
        legend.prune_and_renumber(&body)
    } else {
        (legend.clone(), body)
    };
    let mut body_cap = usize::MAX;
    let (final_header, final_body, kept_lines) = loop {
        let (cut_body, kept_lines) =
            cut_to_cap(&full_body, body_cap, tier1_offset, &emitted_bodies, opts);
        // Re-prune after a cut so directories from cut lines never linger in PATHS.
        let (final_legend, final_body) =
            if opts.format == WireFormat::Tree && cut_body.len() < full_body.len() {
                full_legend.prune_and_renumber(&cut_body)
            } else {
                (full_legend.clone(), cut_body)
            };
        let header = if opts.format == WireFormat::Tree {
            render_header_and_paths(engine, result, &final_legend, opts)
        } else {
            header_block.clone()
        };
        let total = header.len() + final_body.len();
        if total <= max_chars || body_cap == 0 {
            break (header, final_body, kept_lines);
        }
        final_truncated = true;
        body_cap = body_cap
            .min(final_body.len())
            .saturating_sub(total - max_chars);
    };
    if let Some(sess) = seen {
        for emitted in &emitted_bodies {
            let first = tier1_offset + emitted.first_line;
            let kept = kept_lines.saturating_sub(first).min(emitted.rows.len());
            sess.record(emitted.nid, emitted.body_hash, &shown_ranges(&emitted.rows[..kept]));
        }
    }

    let mut text = String::with_capacity(final_header.len() + final_body.len());
    text.push_str(&final_header);
    text.push_str(&final_body);

    // Final hard ceiling guard (a header that alone exceeds the budget).
    if text.len() > max_chars {
        text = truncate_utf8_at_line_boundary(&text, max_chars);
        final_truncated = true;
    }

    let total_chars = text.len();
    KnapsackOutput {
        text,
        total_chars,
        max_chars,
        tier1_chars: tier1_buf.len(),
        tier2_chars: tier2_buf.len(),
        tier3_chars: final_header.len() + tier3_block.len(),
        tier4_chars: tier4_buf.len(),
        bodies_included,
        bodies_sliced,
        bodies_seen_deduped,
        overflow_count,
        truncated: final_truncated,
    }
}

fn render_header_and_paths(
    engine: &QueryEngine,
    result: &FindResult,
    legend: &PathLegend,
    opts: &KnapsackOptions,
) -> String {
    let unique_files: HashSet<&str> = result
        .matches
        .iter()
        .map(|m| m.detail.file_path.as_str())
        .collect();
    let epoch = engine.snapshot_epoch();
    let ms = (result.elapsed_us as f64) / 1000.0;
    let mut out = String::new();
    for w in result.warnings.iter().filter(|w| w.starts_with(SYNTAX_WARNING_PREFIX)) {
        match opts.format {
            WireFormat::Raw => out.push_str(&format!("```\n{w}\n```\n\n")),
            WireFormat::Tty if opts.tty.color => {
                out.push_str(&format!("\x1b[1;33m{w}\x1b[0m\n"));
            }
            WireFormat::Tree | WireFormat::Tty => out.push_str(&format!("{w}\n")),
        }
    }

    let trunc_suffix = if result.omitted_matches > 0 {
        format!(" [truncated: {}/{}]", result.returned(), result.total())
    } else {
        String::new()
    };

    match opts.format {
        WireFormat::Tree => {
            out.push_str(&format!(
                "PANO: find '{}' | {} match(es){trunc_suffix} · {} file(s) · {} flow(s) · {:.1}ms · epoch {}\n",
                result.query,
                result.matches.len(),
                unique_files.len(),
                result.flows.len(),
                ms,
                epoch
            ));
            out.push_str(&legend.render_header());
            if !result.missing_symbols.is_empty() {
                out.push_str(&engine.missing_report(&result.missing_symbols));
            }
        }
        WireFormat::Raw => {
            out.push_str(&format!(
                "# find `{}` ({} matches{trunc_suffix}, {} files, epoch {})\n\n",
                result.query,
                result.matches.len(),
                unique_files.len(),
                epoch
            ));
            if !result.missing_symbols.is_empty() {
                out.push_str(&format!(
                    "**Missing symbols:** {}\n\n",
                    result.missing_symbols.join(", ")
                ));
            }
        }
        WireFormat::Tty => {
            if opts.tty.color {
                out.push_str(&format!(
                    "\x1b[1mPANO:\x1b[0m find '\x1b[36m{}\x1b[0m' \x1b[90m| {} match(es){trunc_suffix} · {} file(s) · {:.1}ms · epoch {}\x1b[0m\n",
                    result.query,
                    result.matches.len(),
                    unique_files.len(),
                    ms,
                    epoch
                ));
            } else {
                out.push_str(&format!(
                    "PANO: find '{}' | {} match(es){trunc_suffix} · {} file(s) · {:.1}ms · epoch {}\n",
                    result.query,
                    result.matches.len(),
                    unique_files.len(),
                    ms,
                    epoch
                ));
            }
            if !result.missing_symbols.is_empty() {
                out.push_str(&engine.missing_report(&result.missing_symbols));
            }
        }
    }
    for w in result.warnings.iter().filter(|w| w.starts_with(NO_PATH_PREFIX)) {
        out.push_str(&format!("{w}\n"));
    }
    out
}

/// True for warnings that [`render_header_and_paths`] already prints at the top.
fn is_header_warning(warning: &str) -> bool {
    warning.starts_with(SYNTAX_WARNING_PREFIX) || warning.starts_with(NO_PATH_PREFIX)
}

fn render_tier3(
    repo_root: &Path,
    result: &FindResult,
    legend: &PathLegend,
    opts: &KnapsackOptions,
    budget: usize,
) -> (String, bool) {
    let mut out = String::new();
    let mut tier3_truncated = false;

    // 1. Guarded FLOW:
    if !result.flows.is_empty() {
        let heading = match opts.format {
            WireFormat::Tree => "FLOW:\n",
            WireFormat::Raw => "## Flow\n\n",
            WireFormat::Tty => {
                if opts.tty.color {
                    "\x1b[1;33mFLOW:\x1b[0m\n"
                } else {
                    "FLOW:\n"
                }
            }
        };
        let mut buf = String::from(heading);
        let formatted_flows: Vec<String> = result
            .flows
            .iter()
            .map(|fp| format_flow_path(repo_root, fp, legend, opts))
            .collect();
        let all_flows_len: usize = formatted_flows.iter().map(String::len).sum();
        let needs_notice =
            result.omitted_flows > 0 || out.len() + buf.len() + all_flows_len > budget;
        let flow_limit = if needs_notice {
            budget.saturating_sub(84)
        } else {
            budget
        };
        let mut shown_flows = 0usize;
        for formatted in &formatted_flows {
            if out.len() + buf.len() + formatted.len() <= flow_limit || shown_flows == 0 {
                buf.push_str(formatted);
                shown_flows += 1;
            } else {
                break;
            }
        }
        let total_omitted = result
            .omitted_flows
            .saturating_add(formatted_flows.len().saturating_sub(shown_flows));
        if total_omitted > 0 {
            tier3_truncated = true;
            let total_flows = shown_flows.saturating_add(total_omitted);
            buf.push_str(&format!(
                "  ... (+{total_omitted} more flow(s) [truncated: {shown_flows}/{total_flows}]; raise --max-chars or run `pano blast`)\n"
            ));
        }
        if buf.len() > heading.len() {
            out.push_str(&buf);
        }
    }

    // 2. BLAST: + TESTS:
    if !result.neighbors.is_empty() || !result.affected_tests.is_empty() {
        let mut buf = String::new();
        if !result.neighbors.is_empty() {
            // OUTLINE names them.
            if result.omitted_neighbors > 0 {
                let ret = result.neighbors.len();
                let tot = ret.saturating_add(result.omitted_neighbors);
                buf.push_str(&format!("BLAST: {ret} neighbor(s) [truncated: {ret}/{tot}]\n"));
            } else {
                buf.push_str(&format!("BLAST: {} neighbor(s)\n", result.neighbors.len()));
            }
        }
        if !result.affected_tests.is_empty() {
            let t_items: Vec<String> = result
                .affected_tests
                .iter()
                .take(6)
                .map(|t| format_test_item(repo_root, t, legend, opts))
                .collect();
            buf.push_str(&format!(
                "TESTS ({}): {}\n",
                result.affected_tests.len(),
                t_items.join(", ")
            ));
        }
        if out.len() + buf.len() <= budget {
            out.push_str(&buf);
        }
    }

    // 3. CONTRACTS: the contracts of the answer first, then those that only share a file with it.
    // Within each, `Drift` comes before `Orphan`/`Undef`/`Matched`. A `Matched` contract that
    // `FLOW:` already shows is left out.
    // `Undef` (a consumer with no indexed definition, such as an env var) is noise here unless
    // the query asks for contracts.
    if !result.contracts.is_empty() {
        let show_undef = result.query.contains("contract:");
        // A flow query and a contract key ask for the contract itself, so `FLOW:` does not replace it.
        let asks_for_contract =
            result.query.contains("~>") || is_contract_shaped(&result.query);
        let has_direct_contract = result.contracts.iter().any(|c| {
            (show_undef || c.status != crate::engine::ContractStatus::Undef)
                && contract_relevance(c, &result.query, &result.flows, &result.matches) <= 1
        });
        let hide_bystanders = has_direct_contract
            && !asks_for_contract
            && !show_undef
            && !result.query.contains("file:")
            && !result.query.contains("kind:route");
        let mut ordered: Vec<&ContractGroup> = result
            .contracts
            .iter()
            .filter(|c| show_undef || c.status != crate::engine::ContractStatus::Undef)
            .filter(|c| {
                !hide_bystanders
                    || contract_relevance(c, &result.query, &result.flows, &result.matches) <= 1
            })
            .filter(|c| {
                !(c.status == crate::engine::ContractStatus::Matched
                    && contract_shown_in_flows(c, &result.flows)
                    && !(asks_for_contract && contract_in_flows(c, &result.flows)))
            })
            .collect();
        ordered.sort_by_cached_key(|c| {
            let status = match c.status {
                crate::engine::ContractStatus::Drift => 0u8,
                crate::engine::ContractStatus::Orphan => 1u8,
                crate::engine::ContractStatus::Undef => 2u8,
                crate::engine::ContractStatus::Matched => 3u8,
            };
            (contract_relevance(c, &result.query, &result.flows, &result.matches), status)
        });
        let mut buf = String::from("CONTRACTS:\n");
        let mut added = 0usize;
        for c in ordered {
            if added >= 6 {
                break;
            }
            let line = format_contract_line(repo_root, c, legend, opts);
            if out.len() + buf.len() + line.len() <= budget {
                buf.push_str(&line);
                added += 1;
            }
        }
        if added > 0 {
            out.push_str(&buf);
        }
    }

    (out, tier3_truncated)
}

fn contract_shown_in_flows(c: &ContractGroup, flows: &[FlowPath]) -> bool {
    let expected_label = crate::engine::format_contract_hop_label(c.contract_type, &c.key);
    let ep_files: HashSet<&str> = c
        .producers
        .iter()
        .chain(&c.consumers)
        .chain(&c.schemas)
        .chain(&c.migrations)
        .map(|ep| ep.file_path.as_str())
        .collect();
    for fp in flows {
        for hop in &fp.hops {
            if !hop.cross_tier {
                continue;
            }
            if hop
                .dynamic_label
                .as_deref()
                .is_some_and(|l| l == expected_label || l.contains(&c.key))
            {
                return true;
            }
            if ep_files.contains(hop.from_file.as_str())
                && ep_files.contains(hop.to_file.as_str())
                && hop.from_file != hop.to_file
            {
                return true;
            }
        }
    }
    false
}

fn format_flow_path(
    repo_root: &Path,
    fp: &FlowPath,
    legend: &PathLegend,
    opts: &KnapsackOptions,
) -> String {
    let conf_badge = if fp.weakest_confidence < 100 {
        format!(
            " [conf: {}%, {}]",
            fp.weakest_confidence,
            fp.weakest_provenance.as_str()
        )
    } else {
        String::new()
    };

    // Concise 1-hop rendering: cross-tier hops show both endpoint locations and a clean
    // `[cross-tier ...]` arrow; in-process dynamic-dispatch links preserve `[dynamic: ...]`.
    if fp.hops.len() == 1 {
        let hop = &fp.hops[0];
        if hop.cross_tier {
            let lbl = hop
                .dynamic_label
                .as_deref()
                .unwrap_or("cross-tier");
            let from_loc = format_loc(repo_root, &hop.from_file, hop.from_line, legend, opts);
            let to_loc = format_loc(repo_root, &hop.to_file, hop.to_line, legend, opts);
            return format!(
                "  {} ({from_loc}) -[{lbl}]-> {} ({to_loc}){conf_badge}\n",
                hop.from_name, hop.to_name
            );
        }
        if let Some(ref dyn_lbl) = hop.dynamic_label {
            let reg = hop
                .registered_at
                .as_deref()
                .map(|r| format!(" @{r}"))
                .unwrap_or_default();
            return format!(
                "  {} -> {}   [dynamic: {dyn_lbl}{reg}]{conf_badge}\n",
                hop.from_name, hop.to_name
            );
        }
    }

    let mut out = String::new();
    let last_hop_idx = fp.hops.len().saturating_sub(1);
    for (idx, hop) in fp.hops.iter().enumerate() {
        if idx == 0 {
            out.push_str(&format!(
                "  {} ({})\n",
                hop.from_name,
                format_loc(repo_root, &hop.from_file, hop.from_line, legend, opts)
            ));
        }
        let mut tags = Vec::new();
        if let Some(ref dyn_lbl) = hop.dynamic_label {
            if hop.cross_tier && dyn_lbl.starts_with("cross-tier") {
                tags.push(dyn_lbl.clone());
            } else {
                let reg = hop
                    .registered_at
                    .as_deref()
                    .map(|r| format!(" @{r}"))
                    .unwrap_or_default();
                tags.push(format!("dynamic: {dyn_lbl}{reg}"));
            }
        } else {
            tags.push(hop.edge_kind.as_str().to_string());
            if let Some(ref via) = hop.via {
                tags.push(format!("via:{via}"));
            }
        }
        if let Some(ref when_g) = hop.when_guard {
            tags.push(format!("when:{when_g}"));
        }
        if hop.observed {
            tags.push("OBS".to_string());
        }
        if hop.cross_tier
            && !hop
                .dynamic_label
                .as_deref()
                .is_some_and(|l| l.starts_with("cross-tier"))
        {
            tags.push("cross-tier".to_string());
        }
        let edge_label = tags.join(" ");
        let arrow = match opts.format {
            WireFormat::Tty if opts.tty.color && hop.observed => {
                format!("\x1b[35m-[{edge_label}]->\x1b[0m")
            }
            WireFormat::Tty if opts.tty.color && (hop.synthesized || hop.when_guard.is_some()) => {
                format!("\x1b[33m-[{edge_label}]->\x1b[0m")
            }
            WireFormat::Tty if opts.tty.color => {
                format!("\x1b[36m-[{edge_label}]->\x1b[0m")
            }
            _ => format!("-[{edge_label}]->"),
        };
        let tail_badge = if idx == last_hop_idx {
            conf_badge.as_str()
        } else {
            ""
        };
        out.push_str(&format!(
            "    {arrow} {} ({}){tail_badge}\n",
            hop.to_name,
            format_loc(repo_root, &hop.to_file, hop.to_line, legend, opts)
        ));
    }
    out
}

fn format_test_item(
    repo_root: &Path,
    t: &AffectedTest,
    legend: &PathLegend,
    opts: &KnapsackOptions,
) -> String {
    let label = if !t.provenance_label.is_empty() {
        t.provenance_label.as_str()
    } else {
        t.evidence.provenance_label()
    };
    let loc = format_path_only(repo_root, &t.file_path, legend, opts);
    if t.test_name == t.file_path {
        return format!("{loc} [{label}]");
    }
    format!("{loc}:{} [{label}]", t.test_name)
}

/// True when the query explicitly asks for test files or test symbols.
fn query_requests_tests(query: &str) -> bool {
    let lower = query.to_ascii_lowercase();
    for tok in lower.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '&' | '|')) {
        if tok.is_empty() || tok.starts_with("~test") {
            continue;
        }
        if tok == "test"
            || tok == "tests"
            || tok == "spec"
            || tok == "test:"
            || tok.ends_with("_test.go")
            || tok.ends_with("_test.rs")
            || tok.contains(".test.")
            || tok.contains(".spec.")
        {
            return true;
        }
    }
    false
}

/// True when every line in `lo..=hi` for `fid` is already covered by merged emitted `SRC:` ranges.
fn is_span_covered(
    ranges: &HashMap<FileId, Vec<(u32, u32)>>,
    fid: FileId,
    lo: u32,
    hi: u32,
) -> bool {
    if lo == 0 || hi < lo {
        return false;
    }
    let Some(list) = ranges.get(&fid) else {
        return false;
    };
    list.iter().any(|&(rlo, rhi)| rlo <= lo && hi <= rhi)
}

type SpineItem = (NodeDetail, Vec<u32>, bool);

/// Reorder `spine_order` across distinct files using Sainte-Laguë divisors (`1, 3, 5, 7, ...`)
/// so top distinct files receive balanced interleaved slots before any single file dominates.
fn order_sainte_lague(spine_order: Vec<SpineItem>) -> Vec<SpineItem> {
    let mut groups: Vec<(FileId, Vec<SpineItem>)> = Vec::new();
    for item in spine_order {
        let fid = item.0.file_id;
        if let Some((_, list)) = groups.iter_mut().find(|(f, _)| *f == fid) {
            list.push(item);
        } else {
            groups.push((fid, vec![item]));
        }
    }
    let n_files = groups.len();
    if n_files <= 1 {
        return groups.into_iter().flat_map(|(_, v)| v).collect();
    }
    // Relevance votes decreasing smoothly by first-appearance file rank.
    let votes: Vec<f64> = (0..n_files)
        .map(|i| 1000.0 / (1.0 + 0.25 * (i as f64)))
        .collect();
    let mut seats = vec![0usize; n_files];
    let mut cursors = vec![0usize; n_files];
    let total_items: usize = groups.iter().map(|(_, v)| v.len()).sum();
    let mut ordered = Vec::with_capacity(total_items);

    // Phase 1: allocate up to per-file soft cap (2) via Sainte-Laguë divisors (1, 3, 5, ...).
    // Phase 2: append remaining symbols beyond soft cap in Sainte-Laguë order.
    for phase_cap in [2usize, usize::MAX] {
        loop {
            let mut best_fi: Option<usize> = None;
            let mut best_q = -1.0f64;
            for fi in 0..n_files {
                if cursors[fi] >= groups[fi].1.len() || cursors[fi] >= phase_cap {
                    continue;
                }
                let divisor = (2 * seats[fi] + 1) as f64;
                let q = votes[fi] / divisor;
                if q > best_q + 1e-12 {
                    best_q = q;
                    best_fi = Some(fi);
                }
            }
            let Some(fi) = best_fi else {
                break;
            };
            let idx = cursors[fi];
            ordered.push(groups[fi].1[idx].clone());
            cursors[fi] += 1;
            seats[fi] += 1;
        }
    }
    ordered
}

fn format_contract_line(
    repo_root: &Path,
    c: &ContractGroup,
    legend: &PathLegend,
    opts: &KnapsackOptions,
) -> String {
    let prod = c
        .producers
        .first()
        .or_else(|| c.schemas.first())
        .map(|ep| format_loc(repo_root, &ep.file_path, ep.line, legend, opts))
        .unwrap_or_else(|| "none".to_string());
    let cons = c
        .consumers
        .first()
        .map(|ep| format_loc(repo_root, &ep.file_path, ep.line, legend, opts))
        .unwrap_or_else(|| "none".to_string());
    format!(
        "  {} {} -> {} <-> {} [{:?}]\n",
        c.contract_type.as_str().to_ascii_uppercase(),
        c.key,
        prod,
        cons,
        c.status
    )
}

fn render_seen_pointer(
    repo_root: &Path,
    detail: &NodeDetail,
    epoch: &str,
    legend: &PathLegend,
    opts: &KnapsackOptions,
) -> String {
    let loc = format_span_loc(
        repo_root,
        &detail.file_path,
        detail.start_line,
        detail.end_line,
        legend,
        opts,
    );
    format!(
        "  {loc} {} {} [epoch {epoch} @seen — omit epoch for full body]\n",
        detail.kind.as_str(),
        detail.qualified_name
    )
}

/// Content words of a query: no question framing, compared by stem.
fn query_content_words(query: &str) -> HashSet<String> {
    let raw: Vec<&str> = query
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| w.len() >= 3)
        .collect();
    let mut words = HashSet::new();
    for tok in crate::selector::filter_bag_stopwords(&raw) {
        words.extend(text_stems(tok));
    }
    words
}

/// Stems of every identifier word in `text`.
fn text_stems(text: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for run in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if run.len() < 3 || !seen.insert(run) {
            continue;
        }
        for w in crate::rank_signals::split_identifier_words_ordered(run) {
            if w.len() >= 3 {
                out.insert(crate::rank_signals::light_stem(&w));
            }
        }
    }
    out
}

/// True when the query is one symbol, with or without graph operators and scope terms.
fn is_focused_query(query: &str) -> bool {
    let terms = query
        .split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '&' | '|'))
        .filter(|t| !t.is_empty() && !t.starts_with('~') && !t.contains(':'))
        .filter(|t| t.chars().any(|c| c.is_ascii_alphabetic()))
        .count();
    terms <= 1
}

/// Methods that call through a function-typed field of `container`, best query overlap first.
///
/// Such a field is where a type meets the outside (`rpc func(req []byte)`, `send: (m) => void`).
/// The function stored in it carries no protocol, and the type only declares the field, so the
/// caller holds the request that the type sends.
fn field_call_sites(
    engine: &QueryEngine,
    container: &NodeDetail,
    query: &str,
) -> Vec<(NodeDetail, Vec<u32>)> {
    if !is_type(container.kind) {
        return Vec::new();
    }
    let words = query_content_words(query);
    let mut found: Vec<(usize, NodeDetail, Vec<u32>)> = Vec::new();
    for field in engine.nodes_in_file_fast(container.file_id, 400) {
        let is_own_field = engine.get_node(field).is_some_and(|rec| {
            matches!(rec.kind, pano_core::NodeKind::Field | pano_core::NodeKind::Property)
                && (container.start_line..=container.end_line).contains(&rec.start_line)
        });
        if !is_own_field {
            continue;
        }
        for call in engine.reverse_neighbors(field) {
            if call.kind != EdgeKind::Calls {
                continue;
            }
            if let Some((_, _, lines)) = found.iter_mut().find(|(_, d, _)| d.nid == call.peer) {
                lines.push(call.callsite_line);
                continue;
            }
            let Some(caller) = engine.get_node_detail(call.peer).filter(|d| !d.is_test) else {
                continue;
            };
            let body = engine
                .read_source_lines(&caller.file_path, caller.start_line, caller.end_line)
                .unwrap_or_default();
            let text: String = body.into_iter().map(|(_, l)| l + "\n").collect();
            let overlap = words.intersection(&body_stems(&caller, &text)).count();
            if overlap > 0 {
                found.push((overlap, caller, vec![call.callsite_line]));
            }
        }
    }
    found.sort_by_key(|(overlap, d, _)| (usize::MAX - overlap, d.start_line));
    found.into_iter().take(FIELD_CALL_SITES).map(|(_, d, lines)| (d, lines)).collect()
}

fn is_type(kind: pano_core::NodeKind) -> bool {
    matches!(
        kind,
        pano_core::NodeKind::Class
            | pano_core::NodeKind::Struct
            | pano_core::NodeKind::Interface
            | pano_core::NodeKind::Trait
    )
}

/// Extracts query phrases/identifiers used to pin relevant lines when a huge body must be sliced.
struct QueryQuoteHelper {
    /// Lowercase identifiers and pairs of adjacent query words for callsite/phrase pinning.
    phrases: Vec<String>,
    /// The query names a single symbol.
    focused: bool,
}

impl QueryQuoteHelper {
    fn new(query: &str) -> Self {
        let lower = query.to_ascii_lowercase();
        let raw: Vec<&str> = query
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .filter(|w| w.len() >= 3)
            .collect();
        let words = crate::selector::filter_bag_stopwords(&raw);
        let pairs = words
            .windows(2)
            .map(|p| format!("{} {}", p[0], p[1]).to_ascii_lowercase())
            .filter(|p| lower.contains(p.as_str()));
        let identifiers = words
            .iter()
            .filter(|w| crate::rank_signals::is_identifier_shaped_token(w))
            .map(|w| w.to_ascii_lowercase());
        Self {
            phrases: pairs.chain(identifiers).collect(),
            focused: is_focused_query(query),
        }
    }

    /// True when the caller named this symbol, or a selector put it on an explicit path.
    fn is_requested(m: &crate::engine::RankedMatch) -> bool {
        m.match_reasons.iter().any(|r| {
            r == "flow"
                || r.starts_with("qualified:")
                || r.strip_prefix("exact:")
                    .is_some_and(crate::rank_signals::is_identifier_shaped_token)
        })
    }

    /// First line of the body that quotes each query phrase/identifier.
    fn quoted_lines(&self, lines: &[(u32, String)]) -> Vec<u32> {
        let quotes = |p: &String| {
            lines
                .iter()
                .find(|(_, l)| l.to_ascii_lowercase().contains(p.as_str()))
                .map(|(n, _)| *n)
        };
        self.phrases.iter().filter_map(quotes).collect()
    }
}

fn body_stems(detail: &NodeDetail, text: &str) -> HashSet<String> {
    let mut stems = text_stems(text);
    stems.extend(text_stems(&detail.qualified_name));
    stems
}

/// Source lines that one rendered output line stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowSpan {
    /// Header, fence or blank line.
    Meta,
    /// These 1-based inclusive source lines are readable in the output.
    Shown(u32, u32),
    /// These source lines are replaced by a recovery command.
    Omitted(u32, u32),
}

/// Merged source ranges that `rows` make readable.
fn shown_ranges(rows: &[RowSpan]) -> Vec<(u32, u32)> {
    merge_ranges(
        rows.iter()
            .filter_map(|row| match *row {
                RowSpan::Shown(lo, hi) => Some((lo, hi)),
                RowSpan::Meta | RowSpan::Omitted(..) => None,
            })
            .collect(),
    )
}

fn count_lines(text: &str) -> usize {
    text.bytes().filter(|b| *b == b'\n').count()
}

/// Rendered text of one symbol, with one [`RowSpan`] per output line.
struct RenderedBody {
    text: String,
    rows: Vec<RowSpan>,
    sliced: bool,
}

/// A body in `tier1_buf`: where it starts and which source lines each output line stands for.
struct EmittedBody {
    nid: NodeId,
    body_hash: u64,
    /// Output line of `tier1_buf` (0-based) that holds the header of this body.
    first_line: usize,
    rows: Vec<RowSpan>,
    body: SymbolBody,
}

/// Current source of one symbol, read once and rendered under several budgets.
struct SymbolBody {
    loc: String,
    qualified_name: String,
    file_path: String,
    first_line: u32,
    last_line: u32,
    lines: Vec<(u32, String)>,
    /// Replaces the whole body when the source cannot be read.
    signature_only: Option<String>,
    hash: u64,
}

impl SymbolBody {
    fn load(
        engine: &QueryEngine,
        detail: &NodeDetail,
        legend: &PathLegend,
        opts: &KnapsackOptions,
    ) -> Self {
        // Include up to 14 contiguous leading doc-comment lines directly above the symbol so
        // contract notes matched by `nodes_fts` / docstrings stay visible alongside the signature.
        let first_line = if detail.start_line > 1 {
            let probe_lo = detail.start_line.saturating_sub(14).max(1);
            let probe_hi = detail.start_line - 1;
            let above = engine
                .read_source_lines(&detail.file_path, probe_lo, probe_hi)
                .unwrap_or_default();
            let mut doc_start = detail.start_line;
            for (ln, txt) in above.iter().rev() {
                let t = txt.trim();
                let is_doc_line = t.starts_with("//")
                    || t.starts_with("/*")
                    || t.starts_with('*')
                    || t.ends_with("*/")
                    || t.starts_with('#');
                if is_doc_line {
                    doc_start = *ln;
                } else {
                    break;
                }
            }
            doc_start
        } else {
            detail.start_line
        };

        let lines = engine
            .read_source_lines(&detail.file_path, first_line, detail.end_line)
            .unwrap_or_default();
        // A file node ends one line past its text when the file closes with a newline.
        let last_line = lines.last().map_or(detail.end_line, |(ln, _)| *ln);
        let loc = format_span_loc(
            engine.repo_root(),
            &detail.file_path,
            first_line,
            last_line,
            legend,
            opts,
        );
        let signature_only = lines.is_empty().then(|| {
            let sig = detail
                .signature
                .as_deref()
                .unwrap_or(detail.qualified_name.as_str())
                .replace('\n', " ");
            format!(
                "  {loc} ({} {})\n  {}\t{sig}\n",
                detail.kind.as_str(),
                detail.qualified_name,
                detail.start_line
            )
        });

        let mut hasher = blake3::Hasher::new();
        hasher.update(detail.file_path.as_bytes());
        hasher.update(&first_line.to_le_bytes());
        hasher.update(&last_line.to_le_bytes());
        for (_, txt) in &lines {
            hasher.update(txt.as_bytes());
            hasher.update(b"\n");
        }
        if let Some(sig) = &signature_only {
            hasher.update(sig.as_bytes());
        }
        let mut hash = [0u8; 8];
        hash.copy_from_slice(&hasher.finalize().as_bytes()[..8]);

        Self {
            loc,
            qualified_name: detail.qualified_name.clone(),
            file_path: detail.file_path.clone(),
            first_line,
            last_line,
            lines,
            signature_only,
            hash: u64::from_le_bytes(hash),
        }
    }

    /// Render the body whole, or as callsite hunks when it is longer than `threshold` lines.
    /// The hunks also cover the `quoted` lines, which hold words copied from the query.
    fn select(
        &self,
        callsites: &[u32],
        quoted: &[u32],
        threshold: usize,
        opts: &KnapsackOptions,
    ) -> RenderedBody {
        if let Some(text) = &self.signature_only {
            return RenderedBody {
                text: text.clone(),
                rows: vec![RowSpan::Meta, RowSpan::Shown(self.first_line, self.last_line)],
                sliced: false,
            };
        }
        if self.lines.len() <= threshold {
            let all = 0..self.lines.len();
            self.render(&[all], false, None, opts)
        } else {
            let mut pins = callsites.to_vec();
            pins.extend_from_slice(quoted);
            let hunks = slice_huge_body(&self.lines, &pins, opts.callsite_context_lines);
            self.render(&hunks, true, None, opts)
        }
    }

    /// Add the end of the body and then lines from its top to a sliced rendering, up to
    /// `max_lines` source lines and `max_bytes` in total. The lines that it already shows stay.
    fn extend_head(
        &self,
        rendered: RenderedBody,
        max_lines: usize,
        max_bytes: usize,
        opts: &KnapsackOptions,
    ) -> RenderedBody {
        let mut keep = vec![false; self.lines.len()];
        for (lo, hi) in shown_ranges(&rendered.rows) {
            keep[(lo - self.first_line) as usize..=(hi - self.first_line) as usize].fill(true);
        }
        let mut lines = keep.iter().filter(|k| **k).count();
        let mut bytes = rendered.text.len();
        let mut grown = false;
        // The end holds what the function returns.
        let tail = self.lines.len().saturating_sub(HEAD_FILL_TAIL_LINES);
        for i in (tail..self.lines.len()).chain(0..tail) {
            if keep[i] {
                continue;
            }
            let (number, text) = &self.lines[i];
            bytes += format!("  {number}\t{text}\n").len();
            lines += 1;
            if lines > max_lines || bytes > max_bytes {
                break;
            }
            keep[i] = true;
            grown = true;
        }
        if grown {
            self.render(&kept_hunks(&keep), true, None, opts)
        } else {
            rendered
        }
    }

    /// Shorten `rendered` to `max_bytes` at a line boundary. The last line then names the exact
    /// command that reads the rest.
    fn clamp(&self, rendered: RenderedBody, max_bytes: usize, opts: &KnapsackOptions) -> RenderedBody {
        if rendered.text.len() <= max_bytes || self.signature_only.is_some() {
            return rendered;
        }
        let kept = shown_ranges(&rendered.rows);
        let hunks: Vec<Range<usize>> = kept
            .iter()
            .map(|&(lo, hi)| {
                (lo - self.first_line) as usize..(hi - self.first_line) as usize + 1
            })
            .collect();
        self.render(&hunks, true, Some(max_bytes), opts)
    }

    /// Render `hunks` (sorted index ranges into `lines`) with a recovery command for each gap.
    fn render(
        &self,
        hunks: &[Range<usize>],
        sliced: bool,
        max_bytes: Option<usize>,
        opts: &KnapsackOptions,
    ) -> RenderedBody {
        let raw = opts.format == WireFormat::Raw;
        let mode_tag = if sliced { "sliced" } else { "full" };
        let (mut text, indent, footer) = if raw {
            let head = format!(
                "### `{}` ({}:L{}-L{}, {mode_tag})\n\n```\n",
                self.qualified_name, self.file_path, self.first_line, self.last_line
            );
            (head, "", "```\n\n")
        } else {
            let head = format!("  {} ({}, {mode_tag}):\n", self.loc, self.qualified_name);
            (head, "  ", "")
        };
        let mut rows = vec![RowSpan::Meta; count_lines(&text)];

        let total = self.lines.len();
        let mut items: Vec<(String, RowSpan)> = Vec::new();
        let mut next = 0usize;
        for hunk in hunks {
            if hunk.start > next {
                items.push(self.gap(next, hunk.start, "omitted", indent, opts.read_hint));
            }
            for (ln, txt) in &self.lines[hunk.clone()] {
                items.push((format!("{indent}{ln}\t{txt}\n"), RowSpan::Shown(*ln, *ln)));
            }
            next = hunk.end;
        }
        if next < total {
            items.push(self.gap(next, total, "omitted", indent, opts.read_hint));
        }

        let budget = max_bytes.map_or(usize::MAX, |m| m.saturating_sub(text.len() + footer.len()));
        let mut keep = items.len();
        if items.iter().map(|(t, _)| t.len()).sum::<usize>() > budget {
            // The hint starts at a later line than any it is measured for, so a few spare bytes
            // cover the digits that differ.
            let hint_len = self.gap(0, total, CUT, indent, opts.read_hint).0.len() + 8;
            let mut used = hint_len;
            keep = items
                .iter()
                .take_while(|(t, _)| {
                    used += t.len();
                    used <= budget
                })
                .count();
            // A gap directly before the cut joins the final hint.
            while keep > 0 && matches!(items[keep - 1].1, RowSpan::Omitted(..)) {
                keep -= 1;
            }
        }
        let resume = items.get(keep).and_then(|(_, row)| match *row {
            RowSpan::Shown(lo, _) | RowSpan::Omitted(lo, _) => Some((lo - self.first_line) as usize),
            RowSpan::Meta => None,
        });
        items.truncate(keep);
        if let Some(from) = resume {
            items.push(self.gap(from, total, CUT, indent, opts.read_hint));
        }
        for (line, row) in items {
            text.push_str(&line);
            rows.push(row);
        }
        text.push_str(footer);
        rows.extend(vec![RowSpan::Meta; count_lines(footer)]);
        RenderedBody { text, rows, sliced }
    }

    /// Placeholder for `lines[from..to]` with the command that reads them.
    fn gap(
        &self,
        from: usize,
        to: usize,
        why: &str,
        indent: &str,
        read_hint: ReadHint,
    ) -> (String, RowSpan) {
        let start = self.first_line + from as u32;
        let end = (self.first_line + to as u32).saturating_sub(1).max(start);
        let how = read_command(&self.file_path, start, end, read_hint);
        (
            format!("{indent}... [L{start}-L{end} {why} — {how}]\n"),
            RowSpan::Omitted(start, end),
        )
    }
}

/// Reason shown when a budget, not the callsite slicer, removed the lines.
const CUT: &str = "truncated to fit budget";

/// Command that reads lines `start..=end` of an indexed file through the caller's interface.
fn read_command(file_path: &str, start: u32, end: u32, read_hint: ReadHint) -> String {
    match read_hint {
        ReadHint::Cli => format!("pano find {file_path} --lines {start}..{end}"),
        ReadHint::Mcp => {
            let count = (end - start + 1).min(MCP_READ_MAX_LINES);
            format!("pano_query(query=\"{file_path}\", mode=\"read\", offset={start}, limit={count})")
        }
    }
}

/// Choose the index ranges of a long body to show: its head, the callsites with `ctx` lines
/// around each, and its tail when no callsite is known.
fn slice_huge_body(lines: &[(u32, String)], callsites: &[u32], ctx: usize) -> Vec<Range<usize>> {
    let total = lines.len();
    let mut keep = vec![false; total];
    // Always preserve leading signature & doc block (first 18 lines).
    for k in keep.iter_mut().take(18.min(total)) {
        *k = true;
    }
    // Keep ±ctx lines around every matched callsite.
    let mut any_callsite = false;
    for &cs_line in callsites {
        if let Some(pos) = lines.iter().position(|(ln, _)| *ln == cs_line) {
            any_callsite = true;
            let lo = pos.saturating_sub(ctx);
            let hi = (pos + ctx + 1).min(total);
            for k in &mut keep[lo..hi] {
                *k = true;
            }
        }
    }
    // If no callsites were pinned, also keep the closing 12 lines (return/exit block).
    if !any_callsite && total > 18 {
        let tail_start = total.saturating_sub(12);
        for k in &mut keep[tail_start..total] {
            *k = true;
        }
    }

    kept_hunks(&keep)
}

/// Index ranges of the runs of `true`.
fn kept_hunks(keep: &[bool]) -> Vec<Range<usize>> {
    let mut hunks = Vec::new();
    let mut i = 0usize;
    while i < keep.len() {
        let start = i;
        while i < keep.len() && keep[i] == keep[start] {
            i += 1;
        }
        if keep[start] {
            hunks.push(start..i);
        }
    }
    hunks
}

/// Cut `text` to `cap` bytes at a line boundary. When the cut falls inside a body, end with the
/// command that reads the rest of it. Returns the text and how many of its original lines remain.
fn cut_to_cap(
    text: &str,
    cap: usize,
    tier1_offset: usize,
    bodies: &[EmittedBody],
    opts: &KnapsackOptions,
) -> (String, usize) {
    if text.len() <= cap {
        return (text.to_string(), count_lines(text));
    }
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut used = 0usize;
    let mut kept = lines
        .iter()
        .take_while(|l| {
            used += l.len();
            used <= cap
        })
        .count();

    let cut_body = bodies.iter().find(|b| {
        let first = tier1_offset + b.first_line;
        let last_source_row = b.rows.iter().rposition(|r| *r != RowSpan::Meta);
        first < kept && last_source_row.is_some_and(|last| kept <= first + last)
    });
    let mut tail = String::new();
    if let Some(b) = cut_body {
        let first = tier1_offset + b.first_line;
        let (indent, footer) = if opts.format == WireFormat::Raw {
            ("", "```\n\n")
        } else {
            ("  ", "")
        };
        let head_rows = b.rows.iter().take_while(|r| **r == RowSpan::Meta).count();
        loop {
            // Too tight for the header and the hint: drop the body, not just its rest.
            if kept < first + head_rows {
                kept = first;
                tail.clear();
                break;
            }
            let from = match b.rows[kept - first] {
                RowSpan::Shown(lo, _) | RowSpan::Omitted(lo, _) => (lo - b.body.first_line) as usize,
                RowSpan::Meta => 0,
            };
            let to = (b.body.last_line - b.body.first_line) as usize + 1;
            tail = b.body.gap(from, to, CUT, indent, opts.read_hint).0 + footer;
            let len: usize = lines[..kept].iter().map(|l| l.len()).sum();
            // The header may change from "full" to "sliced".
            if len + tail.len() + 2 <= cap {
                break;
            }
            kept -= 1;
        }
        let mut out = String::with_capacity(cap);
        for (i, line) in lines[..kept].iter().enumerate() {
            if i == first {
                out.push_str(&line.replace(", full)", ", sliced)"));
            } else {
                out.push_str(line);
            }
        }
        out.push_str(&tail);
        return (out, kept);
    }
    (lines[..kept].concat(), kept)
}

fn render_neighbor_line(
    repo_root: &Path,
    nb: &ImpactedSymbol,
    legend: &PathLegend,
    opts: &KnapsackOptions,
) -> String {
    let loc = format_loc(repo_root, &nb.file_path, nb.start_line, legend, opts);
    let obs_tag = if nb.observed { " [OBS]" } else { "" };
    let label = match nb.signature.as_deref() {
        Some(sig) => label_with_signature(&nb.name, &nb.qualified_name, sig),
        None => nb.qualified_name.clone(),
    };
    let clean = label.split_whitespace().collect::<Vec<_>>().join(" ");
    format!("  {loc} {} {clean}{obs_tag}\n", nb.kind.as_str())
}

/// `signature`, with the symbol's name in front unless it declares the name itself. A bare signature
/// (`(obj any) error`, `= connect("app.db")`) tells the reader nothing.
fn label_with_signature(name: &str, qualified_name: &str, signature: &str) -> String {
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let declares = |only_called: bool| {
        signature.match_indices(name).any(|(at, _)| {
            let after = &signature[at + name.len()..];
            !signature[..at].ends_with(is_word)
                && !after.starts_with(is_word)
                && (!only_called || after.starts_with(['(', '<']))
        })
    };
    match signature.chars().next() {
        Some('=' | ':') => format!("{qualified_name} {signature}"),
        Some('(' | '<' | '[') if !declares(true) => format!("{qualified_name}{signature}"),
        Some(_) if declares(false) => signature.to_string(),
        _ => format!("{qualified_name} {signature}"),
    }
}

fn render_outline_detail_line(
    engine: &QueryEngine,
    det: &NodeDetail,
    legend: &PathLegend,
    opts: &KnapsackOptions,
) -> String {
    let loc = format_loc(engine.repo_root(), &det.file_path, det.start_line, legend, opts);
    let label = match det.signature.as_deref() {
        Some(sig) => label_with_signature(&det.name, &det.qualified_name, sig),
        None if det.end_line == det.start_line => engine
            .read_source_lines(&det.file_path, det.start_line, det.start_line)
            .and_then(|lines| lines.into_iter().next())
            .map(|(_, l)| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .unwrap_or_else(|| det.qualified_name.clone()),
        None => det.qualified_name.clone(),
    };
    let clean = label.split_whitespace().collect::<Vec<_>>().join(" ");
    format!("  {loc} {} {clean}\n", det.kind.as_str())
}

#[allow(clippy::too_many_arguments)]
fn render_tier4(
    repo_root: &Path,
    overflow_nodes: &[NodeDetail],
    overflow_neighbors: &[&ImpactedSymbol],
    omitted_matches: usize,
    omitted_neighbors: usize,
    boundaries: &[DynamicBoundary],
    warnings: &[String],
    legend: &PathLegend,
    opts: &KnapsackOptions,
    budget: usize,
) -> (String, usize, bool) {
    let mut out = String::new();
    let mut overflow_count = omitted_matches + omitted_neighbors;
    let mut truncated = omitted_matches > 0 || omitted_neighbors > 0;

    // 1. MORE: lossless overflow pointers in relevance order (zero silent drops!)
    if !overflow_nodes.is_empty()
        || !overflow_neighbors.is_empty()
        || omitted_matches > 0
        || omitted_neighbors > 0
    {
        let mut by_file: Vec<(&str, Vec<String>)> = Vec::new();
        let mut file_idx: HashMap<&str, usize> = HashMap::new();
        for n in overflow_nodes {
            let sym = format!("{}:{}", n.name, n.start_line);
            let idx = *file_idx.entry(n.file_path.as_str()).or_insert_with(|| {
                let i = by_file.len();
                by_file.push((n.file_path.as_str(), Vec::new()));
                i
            });
            if !by_file[idx].1.contains(&sym) {
                by_file[idx].1.push(sym);
                overflow_count += 1;
            }
        }
        for nb in overflow_neighbors {
            let sym = format!("{}:{}", nb.name, nb.start_line);
            let idx = *file_idx.entry(nb.file_path.as_str()).or_insert_with(|| {
                let i = by_file.len();
                by_file.push((nb.file_path.as_str(), Vec::new()));
                i
            });
            if !by_file[idx].1.contains(&sym) {
                by_file[idx].1.push(sym);
                overflow_count += 1;
            }
        }

        let full_lines: Vec<String> = by_file
            .iter()
            .map(|(fp, syms)| {
                let loc = format_path_only(repo_root, fp, legend, opts);
                format!("  - {loc}: {}\n", syms.join(", "))
            })
            .collect();
        let mut extra_more_lines: Vec<String> = Vec::new();
        if omitted_matches > 0 {
            extra_more_lines.push(format!(
                "  - +{omitted_matches} more match(es) omitted by limit; pass `--limit 0` (or `limit: 0` in MCP) or run `pano blast`\n"
            ));
        }
        if omitted_neighbors > 0 {
            extra_more_lines.push(format!(
                "  - +{omitted_neighbors} more neighbor(s) omitted; pass `--limit 0` or run `pano blast`\n"
            ));
        }
        let extra_len: usize = extra_more_lines.iter().map(String::len).sum();
        let full_len: usize =
            "MORE:\n".len() + full_lines.iter().map(String::len).sum::<usize>() + extra_len;

        let mut more_buf = String::from("MORE:\n");
        if out.len() + full_len <= budget {
            for line in full_lines {
                more_buf.push_str(&line);
            }
            for line in &extra_more_lines {
                more_buf.push_str(line);
            }
        } else {
            // Budget is tight: emit 10-symbol round-robin slices across files in relevance order
            // so one large file (e.g. `app.py`) never starves other matched files.
            const CHUNK: usize = 10;
            let mut cursors = vec![0usize; by_file.len()];
            let mut omitted_files = 0usize;
            'outer: loop {
                let mut progressed = false;
                for (fi, (fp, syms)) in by_file.iter().enumerate() {
                    if cursors[fi] >= syms.len() {
                        continue;
                    }
                    let end = (cursors[fi] + CHUNK).min(syms.len());
                    let loc = format_path_only(repo_root, fp, legend, opts);
                    let line = format!("  - {loc}: {}\n", syms[cursors[fi]..end].join(", "));
                    if out.len() + more_buf.len() + line.len() + 48 <= budget {
                        more_buf.push_str(&line);
                        cursors[fi] = end;
                        progressed = true;
                    } else {
                        truncated = true;
                        omitted_files = by_file
                            .iter()
                            .enumerate()
                            .filter(|(i, (_, s))| cursors[*i] < s.len())
                            .count();
                        break 'outer;
                    }
                }
                if !progressed {
                    break;
                }
            }
            if truncated && omitted_files > 0 {
                let tail =
                    format!("  - ... ({omitted_files} more file(s) omitted due to budget)\n");
                if out.len() + more_buf.len() + tail.len() <= budget {
                    more_buf.push_str(&tail);
                }
            }
            for line in &extra_more_lines {
                if out.len() + more_buf.len() + line.len() <= budget {
                    more_buf.push_str(line);
                }
            }
        }
        if more_buf.len() > "MORE:\n".len() {
            out.push_str(&more_buf);
        }
    }

    // 2. NOTE: dynamic boundaries ("Where the graph stops") + warnings
    if !boundaries.is_empty() || !warnings.is_empty() {
        let mut note_buf = String::from("NOTE:\n");
        let (open, blind): (Vec<_>, Vec<_>) =
            boundaries.iter().partition(|b| !b.candidates.is_empty());
        // Preserve every file:line and reason on no-candidate boundaries, losslessly grouping
        // multiple boundaries in the same `(file_path, reason)` on one line.
        type BlindGroup<'a> = (&'a str, &'a str, Vec<(&'a str, u32)>);
        let mut blind_groups: Vec<BlindGroup<'_>> = Vec::new();
        for b in &blind {
            let site = (b.at_symbol.as_str(), b.line);
            if let Some(group) = blind_groups
                .iter_mut()
                .find(|(fp, reason, _)| *fp == b.file_path && *reason == b.reason)
            {
                if !group.2.contains(&site) {
                    group.2.push(site);
                }
            } else {
                blind_groups.push((&b.file_path, &b.reason, vec![site]));
            }
        }
        for (file_path, reason, sites) in blind_groups {
            let line = if sites.len() == 1 {
                let (sym, ln) = sites[0];
                let loc = format_loc(repo_root, file_path, ln, legend, opts);
                format!(
                    "  Where the graph stops: {sym} ({loc}) — {reason} [no static subtypes resolved]\n"
                )
            } else {
                let file_loc = format_path_only(repo_root, file_path, legend, opts);
                let items: Vec<String> = sites
                    .iter()
                    .map(|(sym, ln)| format!("{sym}:{ln}"))
                    .collect();
                format!(
                    "  Where the graph stops: {file_loc}: {} — {reason} [no static subtypes resolved]\n",
                    items.join(", ")
                )
            };
            if out.len() + note_buf.len() + line.len() <= budget {
                note_buf.push_str(&line);
            } else {
                truncated = true;
            }
        }
        for b in open {
            let loc = format_loc(repo_root, &b.file_path, b.line, legend, opts);
            let cands: Vec<String> = b
                .candidates
                .iter()
                .take(4)
                .map(|c| format!("{} ({}%)", c.qualified_name, c.confidence))
                .collect();
            let cand_str = if cands.is_empty() {
                "no static subtypes resolved".to_string()
            } else {
                format!("candidates: {}", cands.join(", "))
            };
            let line = format!(
                "  Where the graph stops: {} ({loc}) — {} [{cand_str}]\n",
                b.at_symbol, b.reason
            );
            if out.len() + note_buf.len() + line.len() <= budget {
                note_buf.push_str(&line);
            } else {
                truncated = true;
            }
        }
        for w in warnings.iter().filter(|w| !is_header_warning(w)) {
            let line = format!("  {w}\n");
            if out.len() + note_buf.len() + line.len() <= budget {
                note_buf.push_str(&line);
            }
        }
        if note_buf.len() > "NOTE:\n".len() {
            out.push_str(&note_buf);
        }
    }

    (out, overflow_count, truncated)
}

fn resolve_osc8_abs(repo_root: &Path, rel_path: &str, opts: &KnapsackOptions) -> std::path::PathBuf {
    opts.osc8_mapper
        .as_ref()
        .and_then(|m| m.resolve_disk_path(rel_path))
        .unwrap_or_else(|| repo_root.join(rel_path))
}

fn format_path_only(
    repo_root: &Path,
    rel_path: &str,
    legend: &PathLegend,
    opts: &KnapsackOptions,
) -> String {
    match opts.format {
        WireFormat::Tree => legend.compact(rel_path),
        WireFormat::Raw => rel_path.to_string(),
        WireFormat::Tty => {
            if opts.tty.osc8 {
                let abs = resolve_osc8_abs(repo_root, rel_path, opts);
                format!(
                    "\x1b]8;;file://{}\x1b\\{}\x1b]8;;\x1b\\",
                    abs.display(),
                    rel_path
                )
            } else {
                rel_path.to_string()
            }
        }
    }
}

fn format_loc(
    repo_root: &Path,
    rel_path: &str,
    line: u32,
    legend: &PathLegend,
    opts: &KnapsackOptions,
) -> String {
    match opts.format {
        WireFormat::Tree => format!("{}:{line}", legend.compact(rel_path)),
        WireFormat::Raw => format!("{rel_path}:{line}"),
        WireFormat::Tty => {
            let label = format!("{rel_path}:{line}");
            if opts.tty.osc8 {
                let abs = resolve_osc8_abs(repo_root, rel_path, opts);
                format!(
                    "\x1b]8;;file://{}#L{line}\x1b\\{label}\x1b]8;;\x1b\\",
                    abs.display()
                )
            } else {
                label
            }
        }
    }
}

fn format_span_loc(
    repo_root: &Path,
    rel_path: &str,
    start_line: u32,
    end_line: u32,
    legend: &PathLegend,
    opts: &KnapsackOptions,
) -> String {
    match opts.format {
        WireFormat::Tree => format!("{}:{start_line}-{end_line}", legend.compact(rel_path)),
        WireFormat::Raw => format!("{rel_path}:{start_line}-{end_line}"),
        WireFormat::Tty => {
            let label = format!("{rel_path}:{start_line}-{end_line}");
            if opts.tty.osc8 {
                let abs = resolve_osc8_abs(repo_root, rel_path, opts);
                format!(
                    "\x1b]8;;file://{}#L{start_line}\x1b\\{label}\x1b]8;;\x1b\\",
                    abs.display()
                )
            } else {
                label
            }
        }
    }
}

fn truncate_utf8_at_line_boundary(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let slice = &s[..end];
    if let Some(nl) = slice.rfind('\n') {
        s[..=nl].to_string()
    } else {
        slice.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn numbered(lines: &[&str]) -> Vec<(u32, String)> {
        lines.iter().enumerate().map(|(i, l)| (i as u32 + 1, (*l).to_string())).collect()
    }

    #[test]
    fn focused_query_is_one_symbol_with_scope_terms() {
        for q in ["TokenStore", "~test: & (TokenStore)", "TokenStore<-1 & ~test:", "kind:fn & run"] {
            assert!(is_focused_query(q), "{q}");
        }
        for q in ["token store", "how does TokenStore work", "~test: & (parse render)"] {
            assert!(!is_focused_query(q), "{q}");
        }
    }

    #[test]
    fn quoted_identifier_counts_until_a_body_holds_it_verbatim() {
        let helper = QueryQuoteHelper::new("root turn ends with RootFailed");
        let split = numbered(&["let root = turn();", "if failed { retry() }"]);
        assert!(helper.quoted_lines(&split).is_empty(), "the parts are not the identifier");
        let whole = numbered(&["match end {", "  outcome=RootFailed(value)", "}"]);
        assert_eq!(helper.quoted_lines(&whole), [2]);
    }

    #[test]
    fn adjacent_query_words_form_a_phrase_only_when_they_touch() {
        let helper = QueryQuoteHelper::new("trust proxy of the request");
        assert!(helper.phrases.contains(&"trust proxy".to_string()));
        assert!(!helper.phrases.contains(&"proxy request".to_string()));
    }

    #[test]
    fn sliced_body_without_callsites_keeps_head_and_closing_tail() {
        let lines: Vec<(u32, String)> = (1..=300).map(|n| (n, format!("line {n}"))).collect();
        let starts: Vec<usize> = slice_huge_body(&lines, &[], 12)
            .iter()
            .map(|r| r.start)
            .collect();
        assert_eq!(starts, [0, 288]);
    }
}
