//! Complete 6-view TUI application state, Context-Packet Basket, live `QueryEngine`
//! integration, inline `pano-viz` preview builder, and bidirectional `BrowserSyncServer`
//! intent controller (`pano-tui::state`).
//!
//! Strictly synchronous — zero `tokio`, `hyper`, or `axum`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as IoWrite;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use pano_core::{
    CliOverrides, ContractKind, DaemonMode, EdgeKind, EffectiveConfig, EnvOverrides, NodeId,
    NodeKind, UserConfig,
};
use pano_query::{
    AffectedTest, BlastResult, BrokenCaller, ContractGroup, ContractQuery, ContractStatus,
    ContractsReport, DeadCodeReport, DeadMode, ExclusionBucket, FindOptions, FindResult,
    FlowOptions, FlowPath, FlowResult, ImpactedSymbol, IndexState, KnapsackOptions, MapResult,
    NodeDetail, OrphanMode, PathLegend, QueryEngine, RankedMatch, SimulationReport, StatusReport,
    TestEvidence, TypeHierarchyResult, UnreachableFilesReport, VirtualEdit, WireFormat,
    analyze_dead_code, find_unreachable_files, load_effective_config, load_env_overrides,
    pack_find_result, simulate_edit, status_report, tia_for_symbols,
};
use pano_viz::{
    BrowserIntent, BrowserSyncServer, BundledCallPill, CallEdgeDetail, ComponentCard,
    CompoundPackage, DEFAULT_VIEWPORT_BUDGET, DiffStatus, DynamicBoundaryCap, IntentOp, PortKind,
    PortSide, SyncEvent, TerminalProtocol, TerminalRenderOptions, TestStatus, TypedPort,
    VIZ_SCHEMA_VERSION, VizGraph, VizMode, VizStats, encode_base64, layout_graph,
    render_terminal_preview,
};
use pano_workspace::{GitCheckout, IgnoreLayer, IgnoreSource, IgnoreStack, discover_repo};
use serde::{Deserialize, Serialize};

use crate::TuiError;
use crate::theme::{MAX_OSC11_TIMEOUT, TuiTheme, detect_terminal_theme};

/// The 6 task-oriented views exposed by `pano-tui`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ActiveView {
    #[default]
    ExploreMap = 1,
    FlowBlast = 2,
    DiffSubtraction = 3,
    Contracts = 4,
    Hygiene = 5,
    AgentBasket = 6,
}

impl ActiveView {
    /// All 6 views in numeric tab order (`1..=6`).
    pub const ALL: [Self; 6] = [
        Self::ExploreMap,
        Self::FlowBlast,
        Self::DiffSubtraction,
        Self::Contracts,
        Self::Hygiene,
        Self::AgentBasket,
    ];

    /// Parse a top-row digit `'1'..='6'` into an [`ActiveView`].
    #[must_use]
    pub const fn from_digit(c: char) -> Option<Self> {
        match c {
            '1' => Some(Self::ExploreMap),
            '2' => Some(Self::FlowBlast),
            '3' => Some(Self::DiffSubtraction),
            '4' => Some(Self::Contracts),
            '5' => Some(Self::Hygiene),
            '6' => Some(Self::AgentBasket),
            _ => None,
        }
    }

    /// 1-based tab number (`1..=6`).
    #[must_use]
    pub const fn number(self) -> u8 {
        self as u8
    }

    /// Compact tab title for the top tab strip.
    #[must_use]
    pub const fn tab_label(self) -> &'static str {
        match self {
            Self::ExploreMap => "Explore",
            Self::FlowBlast => "Flow",
            Self::DiffSubtraction => "Diff",
            Self::Contracts => "Contracts",
            Self::Hygiene => "Hygiene",
            Self::AgentBasket => "Agent & Basket",
        }
    }

    /// Full descriptive view name shown in the status bar and view headers.
    #[must_use]
    pub const fn full_title(self) -> &'static str {
        match self {
            Self::ExploreMap => "Explore / Map",
            Self::FlowBlast => "Flow & Blast",
            Self::DiffSubtraction => "Diff Subtraction",
            Self::Contracts => "Contracts Split-Inspector",
            Self::Hygiene => "Hygiene",
            Self::AgentBasket => "Agent Tail & Context-Packet Basket",
        }
    }
}

/// Active keyboard binding preset (both Vim and CUA support arrow keys and SGR mouse).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeymapMode {
    #[default]
    Vim,
    Cua,
}

/// Read-only daemon pre-warmer status rendered in the bottom status bar (zero IPC).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DaemonStatus {
    #[default]
    Off,
    Warm,
}

impl DaemonStatus {
    /// Exact status-bar badge string (`daemon: off` or `daemon: warm`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "daemon: off",
            Self::Warm => "daemon: warm",
        }
    }
}

/// Active sub-tab inside View 5 (Hygiene).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum HygieneTab {
    #[default]
    DeadSymbols,
    OrphanFiles,
}

/// Inclusion granularity for each staged Context-Packet Basket item (`m` cycles).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InclusionMode {
    #[default]
    Body,
    Signature,
    Tree,
}

impl InclusionMode {
    /// Cycle `Body -> Signature -> Tree -> Body`.
    #[must_use]
    pub const fn cycle(self) -> Self {
        match self {
            Self::Body => Self::Signature,
            Self::Signature => Self::Tree,
            Self::Tree => Self::Body,
        }
    }

    /// Compact badge label for View 6.
    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Body => "BODY",
            Self::Signature => "SIG",
            Self::Tree => "TREE",
        }
    }
}

/// Underlying payload of a Context-Packet Basket item staged via `Space`.
#[derive(Debug, Clone)]
pub enum BasketItemKind {
    Symbol {
        detail: NodeDetail,
    },
    Flow {
        label: String,
        path: FlowPath,
    },
    Contract {
        group: ContractGroup,
    },
    Hygiene {
        label: String,
        file_path: String,
        line: u32,
        is_orphan_file: bool,
    },
}

/// Single staged item inside [`ContextBasket`].
#[derive(Debug, Clone)]
pub struct BasketItem {
    /// Stable deduplication key (e.g. `sym:<nid>`, `flow:<label>`, `cntr:<type>:<key>`).
    pub key: String,
    pub title: String,
    pub file_path: String,
    pub line: u32,
    pub mode: InclusionMode,
    pub kind: BasketItemKind,
    pub estimated_tokens: usize,
}

impl BasketItem {
    fn estimate_tokens(kind: &BasketItemKind, mode: InclusionMode) -> usize {
        match kind {
            BasketItemKind::Symbol { detail } => {
                let lines = detail.end_line.saturating_sub(detail.start_line) as usize + 1;
                match mode {
                    InclusionMode::Body => (lines * 11).clamp(40, 1200),
                    InclusionMode::Signature => 28,
                    InclusionMode::Tree => 14,
                }
            }
            BasketItemKind::Flow { path, .. } => match mode {
                InclusionMode::Body => 48 + path.hops.len() * 44,
                InclusionMode::Signature => 24 + path.hops.len() * 22,
                InclusionMode::Tree => 16 + path.hops.len() * 14,
            },
            BasketItemKind::Contract { group } => {
                let endpoints = group.producers.len()
                    + group.consumers.len()
                    + group.schemas.len()
                    + group.migrations.len();
                match mode {
                    InclusionMode::Body => 40 + endpoints * 36,
                    InclusionMode::Signature => 24 + endpoints * 18,
                    InclusionMode::Tree => 14 + endpoints * 10,
                }
            }
            BasketItemKind::Hygiene { .. } => match mode {
                InclusionMode::Body => 64,
                InclusionMode::Signature => 24,
                InclusionMode::Tree => 12,
            },
        }
    }

    /// Update the item's inclusion mode and refresh its token estimate.
    pub fn set_mode(&mut self, mode: InclusionMode) {
        self.mode = mode;
        self.estimated_tokens = Self::estimate_tokens(&self.kind, mode);
    }
}

/// Universal Context-Packet Basket shared across all 6 TUI views.
#[derive(Debug, Clone, Default)]
pub struct ContextBasket {
    items: Vec<BasketItem>,
}

impl ContextBasket {
    /// Number of staged items.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// True if no items are staged.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Borrow all staged items in insertion order.
    #[must_use]
    pub fn items(&self) -> &[BasketItem] {
        &self.items
    }

    /// Mutable access to staged items.
    pub fn items_mut(&mut self) -> &mut Vec<BasketItem> {
        &mut self.items
    }

    /// True if an item with `key` is currently staged.
    #[must_use]
    pub fn contains_key(&self, key: &str) -> bool {
        self.items.iter().any(|item| item.key == key)
    }

    /// Stage `item` if absent, or unstage it if already present.
    /// Returns `true` when staged, `false` when unstaged.
    pub fn toggle(&mut self, item: BasketItem) -> bool {
        if let Some(pos) = self.items.iter().position(|existing| existing.key == item.key) {
            self.items.remove(pos);
            false
        } else {
            self.items.push(item);
            true
        }
    }

    /// Cycle [`InclusionMode`] on the item at `idx`.
    pub fn cycle_mode_at(&mut self, idx: usize) -> Option<InclusionMode> {
        let item = self.items.get_mut(idx)?;
        let next = item.mode.cycle();
        item.set_mode(next);
        Some(next)
    }

    /// Cycle [`InclusionMode`] on the item matching `key`.
    pub fn cycle_mode_by_key(&mut self, key: &str) -> Option<InclusionMode> {
        let pos = self.items.iter().position(|i| i.key == key)?;
        self.cycle_mode_at(pos)
    }

    /// Remove item at `idx` if present.
    pub fn remove_at(&mut self, idx: usize) -> Option<BasketItem> {
        if idx < self.items.len() {
            Some(self.items.remove(idx))
        } else {
            None
        }
    }

    /// Remove all staged items.
    pub fn clear(&mut self) {
        self.items.clear();
    }

    /// Total estimated tokens across all staged items.
    #[must_use]
    pub fn total_tokens_estimate(&self) -> usize {
        self.items.iter().map(|i| i.estimated_tokens).sum()
    }

    /// Render the lossless 1-based `PATHS: @1=` compact Agent Context Packet,
    /// reusing `pano_query::knapsack` (`PathLegend` + `pack_find_result`).
    #[must_use]
    pub fn render_packet(&self, engine: &QueryEngine) -> String {
        if self.items.is_empty() {
            return String::from(
                "PATHS: @1=.\n# Context-Packet Basket is empty. Press Space on any symbol, flow, or contract to stage.\n",
            );
        }

        // Fast path: when all staged items are Body-mode symbols, flows, or contracts,
        // delegate directly to `pano_query::knapsack::pack_find_result` so wire output
        // stays byte-aligned with CLI/MCP `WireFormat::Tree`.
        let mut all_knapsack_body = true;
        let mut matches = Vec::new();
        let mut flows = Vec::new();
        let mut contracts = Vec::new();
        let mut seed_nids = Vec::new();

        for item in &self.items {
            match (&item.kind, item.mode) {
                (BasketItemKind::Symbol { detail }, InclusionMode::Body) => {
                    seed_nids.push(detail.nid);
                    matches.push(RankedMatch {
                        detail: detail.clone(),
                        score: 1000,
                        match_reasons: vec!["basket".to_string()],
                        matched_lines: vec![detail.start_line],
                    });
                }
                (BasketItemKind::Flow { path, .. }, InclusionMode::Body) => {
                    flows.push(path.clone());
                }
                (BasketItemKind::Contract { group }, InclusionMode::Body) => {
                    contracts.push(group.clone());
                }
                _ => {
                    all_knapsack_body = false;
                }
            }
        }

        if all_knapsack_body && (!matches.is_empty() || !flows.is_empty() || !contracts.is_empty())
        {
            let affected_tests = if seed_nids.is_empty() {
                Vec::new()
            } else {
                tia_for_symbols(engine, &seed_nids, 3).affected_tests
            };
            let synthetic = FindResult {
                query: "basket".to_string(),
                matches,
                literal_hits: Vec::new(),
                flows,
                neighbors: Vec::new(),
                contracts,
                affected_tests,
                dynamic_boundaries: Vec::new(),
                missing_symbols: Vec::new(),
                omitted_flows: 0,
                omitted_matches: 0,
                omitted_neighbors: 0,
                warnings: Vec::new(),
                elapsed_us: 0,
            };
            let packed = pack_find_result(
                engine,
                &synthetic,
                &KnapsackOptions {
                    max_chars: 64_000,
                    format: WireFormat::Tree,
                    ..KnapsackOptions::default()
                },
                None,
            );
            if packed.text.starts_with("PATHS:") {
                return packed.text;
            }
            return format!("PATHS: @1=.\n{}", packed.text);
        }

        // Mixed inclusion-mode packet (Body | Signature | Tree | Hygiene), using
        // `pano_query::knapsack::PathLegend` for lossless 1-based `@1=` prefix encoding.
        let mut raw_paths: Vec<String> = Vec::new();
        for item in &self.items {
            if !item.file_path.is_empty() {
                raw_paths.push(item.file_path.clone());
            }
            match &item.kind {
                BasketItemKind::Flow { path, .. } => {
                    for hop in &path.hops {
                        raw_paths.push(hop.from_file.clone());
                        raw_paths.push(hop.to_file.clone());
                    }
                }
                BasketItemKind::Contract { group } => {
                    for ep in group
                        .producers
                        .iter()
                        .chain(&group.consumers)
                        .chain(&group.schemas)
                        .chain(&group.migrations)
                    {
                        raw_paths.push(ep.file_path.clone());
                    }
                }
                _ => {}
            }
        }
        let legend = PathLegend::build(raw_paths.iter().map(String::as_str));
        let mut out = String::new();
        let header = legend.render_header();
        if header.is_empty() {
            out.push_str("PATHS: @1=.\n");
        } else {
            out.push_str(&header);
        }

        let compact = |rel: &str| -> String {
            let c = legend.compact(rel);
            if legend.entries().is_empty() && !rel.contains('/') && !rel.is_empty() {
                format!("@1/{rel}")
            } else {
                c
            }
        };

        let mut flow_lines = Vec::new();
        let mut contract_lines = Vec::new();
        let mut sym_lines = Vec::new();
        let mut hygiene_lines = Vec::new();

        for item in &self.items {
            match &item.kind {
                BasketItemKind::Symbol { detail } => {
                    let loc = format!(
                        "{}:{}-{}",
                        compact(&detail.file_path),
                        detail.start_line,
                        detail.end_line
                    );
                    match item.mode {
                        InclusionMode::Body => {
                            let mut block =
                                format!("  [BODY] {} {} ({})\n", detail.kind.as_str(), detail.qualified_name, loc);
                            let lines = engine
                                .read_source_lines(
                                    &detail.file_path,
                                    detail.start_line,
                                    detail.end_line.min(detail.start_line.saturating_add(119)),
                                )
                                .unwrap_or_default();
                            if lines.is_empty() {
                                if let Some(sig) = &detail.signature {
                                    let _ = writeln!(block, "    {sig}");
                                }
                            } else {
                                for (ln, text) in lines {
                                    let _ = writeln!(block, "    {ln:>4} | {text}");
                                }
                            }
                            sym_lines.push(block);
                        }
                        InclusionMode::Signature => {
                            let sig = detail
                                .signature
                                .as_deref()
                                .unwrap_or(detail.qualified_name.as_str());
                            sym_lines.push(format!("  [SIG] {loc} {sig}\n"));
                        }
                        InclusionMode::Tree => {
                            sym_lines.push(format!(
                                "  [TREE] {}:{} {} {}\n",
                                compact(&detail.file_path),
                                detail.start_line,
                                detail.kind.as_str(),
                                detail.qualified_name
                            ));
                        }
                    }
                }
                BasketItemKind::Flow { label, path } => {
                    let mut block = format!("  [{}] {}\n", item.mode.badge(), label);
                    for hop in &path.hops {
                        let via = hop
                            .via
                            .as_deref()
                            .map(|v| format!(" via {v}"))
                            .unwrap_or_default();
                        let guard = hop
                            .when_guard
                            .as_deref()
                            .map(|g| format!(" WHEN {g}"))
                            .unwrap_or_default();
                        let obs = if hop.observed { " [OBS]" } else { "" };
                        let _ = writeln!(
                            block,
                            "    {}:{} {} -> {}:{} {}{}{}{}",
                            compact(&hop.from_file),
                            hop.from_line,
                            hop.from_name,
                            compact(&hop.to_file),
                            hop.to_line,
                            hop.to_name,
                            via,
                            guard,
                            obs
                        );
                    }
                    flow_lines.push(block);
                }
                BasketItemKind::Contract { group } => {
                    let status = format!("{:?}", group.status).to_uppercase();
                    let mut block = format!(
                        "  [{}] {} {} [{}]\n",
                        item.mode.badge(),
                        group.contract_type.as_str(),
                        group.key,
                        status
                    );
                    if let Some(reason) = &group.drift_reason {
                        let _ = writeln!(block, "    drift: {reason}");
                    }
                    if item.mode != InclusionMode::Tree {
                        for ep in &group.producers {
                            let _ = writeln!(
                                block,
                                "    producer: {}:{} {}",
                                compact(&ep.file_path),
                                ep.line,
                                ep.symbol_name.as_deref().unwrap_or("<producer>")
                            );
                        }
                        for ep in &group.consumers {
                            let _ = writeln!(
                                block,
                                "    consumer: {}:{} {}",
                                compact(&ep.file_path),
                                ep.line,
                                ep.symbol_name.as_deref().unwrap_or("<consumer>")
                            );
                        }
                    }
                    contract_lines.push(block);
                }
                BasketItemKind::Hygiene {
                    label,
                    file_path,
                    line,
                    is_orphan_file,
                } => {
                    let tag = if *is_orphan_file { "ORPHAN" } else { "DEAD" };
                    hygiene_lines.push(format!(
                        "  [{}] {}:{} {}\n",
                        tag,
                        compact(file_path),
                        line,
                        label
                    ));
                }
            }
        }

        if !flow_lines.is_empty() {
            out.push_str("FLOW:\n");
            for l in flow_lines {
                out.push_str(&l);
            }
        }
        if !contract_lines.is_empty() {
            out.push_str("CONTRACTS:\n");
            for l in contract_lines {
                out.push_str(&l);
            }
        }
        if !sym_lines.is_empty() {
            out.push_str("SRC:\n");
            for l in sym_lines {
                out.push_str(&l);
            }
        }
        if !hygiene_lines.is_empty() {
            out.push_str("HYGIENE:\n");
            for l in hygiene_lines {
                out.push_str(&l);
            }
        }
        out
    }
}

/// Encode `text` into an OSC-52 clipboard escape sequence (with optional tmux DCS passthrough).
#[must_use]
pub fn encode_osc52(text: &str, in_tmux: bool) -> String {
    let b64 = encode_base64(text.as_bytes());
    if in_tmux {
        format!("\x1bPtmux;\x1b\x1b]52;c;{b64}\x07\x1b\\")
    } else {
        format!("\x1b]52;c;{b64}\x07")
    }
}

/// Best-effort system clipboard write fallback (`pbcopy` / `wl-copy` / `xclip`).
/// Never fails hard if no clipboard utility is available (e.g. headless SSH or CI).
pub fn try_system_clipboard_copy(text: &str) -> bool {
    let candidates: &[(&str, &[&str])] = if cfg!(target_os = "macos") {
        &[("pbcopy", &[])]
    } else {
        &[
            ("wl-copy", &[]),
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
        ]
    };

    for &(cmd, args) in candidates {
        if let Ok(mut child) = Command::new(cmd)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                if stdin.write_all(text.as_bytes()).is_ok() {
                    drop(stdin);
                    if child.wait().is_ok_and(|s| s.success()) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Active ignore provenance summary surfaced in View 5 (Hygiene).
#[derive(Debug, Clone, Default)]
pub struct IgnoreSummary {
    pub sources: Vec<IgnoreSource>,
    pub excluded_count: u64,
    pub ignore_fingerprint: String,
}

impl IgnoreSummary {
    /// Human-readable one-line summary rendered in View 5 (Hygiene).
    #[must_use]
    pub fn format_summary_line(&self) -> String {
        let mut labels: Vec<String> = Vec::new();
        for src in &self.sources {
            if src.layer == IgnoreLayer::SafetyDefaults {
                continue;
            }
            let display = if src.source_file.contains("/.config/panograph/ignore") {
                "~/.config/panograph/ignore".to_string()
            } else if src.legacy_fallback {
                format!("{} (RO)", src.source_file)
            } else {
                src.source_file.clone()
            };
            if !labels.contains(&display) {
                labels.push(display);
            }
        }
        if labels.is_empty() {
            labels.push(".gitignore".to_string());
            labels.push("~/.config/panograph/ignore".to_string());
            labels.push(".panographignore".to_string());
        }
        format!(
            "Ignores: {} ({} excluded) · pano check --why-ignored",
            labels.join(" · "),
            self.excluded_count
        )
    }
}

/// Single recent agent/query event displayed in View 6's live tail.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentTailEntry {
    pub timestamp: String,
    pub status: String,
    pub tool: String,
    pub query: String,
    pub latency_ms: f64,
    pub note: String,
    pub is_fallback: bool,
}

/// Deferred side-effect requested by key/mouse handling for the live terminal event loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingAction {
    OpenEditor { file_path: PathBuf, line: u32 },
    EmitOsc52(String),
}

/// Configuration passed into [`crate::run_tui`] and [`AppState::open`].
#[derive(Debug, Clone)]
pub struct TuiOptions {
    pub initial_view: ActiveView,
    pub initial_query: Option<String>,
    pub diff_mode: bool,
    /// Explicit theme override; `None` runs bounded `<=50 ms` OSC 11 detection -> `DarkPaper`.
    pub theme: Option<TuiTheme>,
    pub keymap: KeymapMode,
    pub no_color: bool,
    pub enable_mouse: bool,
    pub poll_interval: Duration,
}

impl Default for TuiOptions {
    fn default() -> Self {
        Self {
            initial_view: ActiveView::ExploreMap,
            initial_query: None,
            diff_mode: false,
            theme: None,
            keymap: KeymapMode::Vim,
            no_color: std::env::var_os("NO_COLOR").is_some(),
            enable_mouse: true,
            poll_interval: Duration::from_millis(50),
        }
    }
}

/// Live 6-view TUI application state backed directly by synchronous [`QueryEngine`].
pub struct AppState {
    pub repo_root: PathBuf,
    pub repo_name: String,
    pub worktree_label: Option<String>,
    pub engine: QueryEngine,
    pub status: Option<StatusReport>,
    pub effective_config: EffectiveConfig,
    pub daemon_status: DaemonStatus,

    // Global shell state
    pub active_view: ActiveView,
    pub theme: TuiTheme,
    pub keymap: KeymapMode,
    pub no_color: bool,
    pub focused_pane: u8,
    pub zoomed: bool,
    pub help_visible: bool,
    pub should_quit: bool,
    pub last_query_us: u64,
    pub status_toast: Option<String>,
    pub pending_action: Option<PendingAction>,

    // View 1: Explore / Map
    pub search_query: String,
    pub search_mode: bool,
    pub map_result: MapResult,
    pub package_filter: Option<usize>,
    pub include_tests: bool,
    pub include_generated: bool,
    pub explore_matches: Vec<RankedMatch>,
    pub explore_selected_idx: usize,
    pub selected_callers: Vec<ImpactedSymbol>,
    pub selected_callees: Vec<ImpactedSymbol>,
    pub selected_hierarchy: Option<TypeHierarchyResult>,
    pub selected_source_lines: Vec<(u32, String)>,

    // View 2: Flow & Blast
    pub flow_result: FlowResult,
    pub flow_selected_idx: usize,
    pub blast_result: Option<BlastResult>,
    pub simulate_active: bool,
    pub simulation_report: Option<SimulationReport>,

    // View 3: Diff Subtraction (main..HEAD)
    pub diff_mode: bool,
    pub diff_files: Vec<String>,
    pub diff_symbols: Vec<NodeDetail>,
    pub diff_broken_callers: Vec<BrokenCaller>,
    pub diff_drifted_contracts: Vec<ContractGroup>,
    pub diff_affected_tests: Vec<AffectedTest>,
    pub diff_selected_idx: usize,

    // View 4: Contracts Split-Inspector
    pub contracts_report: ContractsReport,
    pub contract_kind_filter: Option<ContractKind>,
    pub contract_drift_only: bool,
    pub contract_selected_idx: usize,
    pub contract_producer_lines: Vec<(u32, String)>,
    pub contract_consumer_lines: Vec<(u32, String)>,

    // View 5: Hygiene (Dead + Orphan + Ignores)
    pub dead_code: DeadCodeReport,
    pub unreachable_files: UnreachableFilesReport,
    pub hygiene_tab: HygieneTab,
    pub hygiene_dead_mode: DeadMode,
    pub hygiene_selected_idx: usize,
    pub hygiene_sim_report: Option<SimulationReport>,
    pub ignore_summary: IgnoreSummary,

    // View 6: Agent Tail & Context-Packet Basket
    pub agent_tail: Vec<AgentTailEntry>,
    pub basket: ContextBasket,
    pub basket_selected_idx: usize,
    pub last_osc52_payload: Option<String>,
    pub last_exported_packet_path: Option<PathBuf>,

    // Inline `pano-viz` preview (`v`) & live `127.0.0.1:0` browser sync (`g`)
    pub preview_visible: bool,
    pub preview_text: Option<String>,
    pub browser_sync: Option<BrowserSyncServer>,
    pub browser_sync_url: Option<String>,
    pub last_synced_intents: Vec<BrowserIntent>,
}

impl AppState {
    /// Open `repo_root` synchronously via [`QueryEngine`] and hydrate all 6 views.
    pub fn open(repo_root: &Path, opts: TuiOptions) -> Result<Self, TuiError> {
        let start = Instant::now();
        let engine = QueryEngine::open(repo_root)?;
        let canonical_root = engine.repo_root().to_path_buf();

        let env_overrides = load_env_overrides().unwrap_or_default();
        let loaded_cfg = load_effective_config(
            Some(&canonical_root),
            &env_overrides,
            &CliOverrides::default(),
        )
        .ok();
        let effective_config = loaded_cfg
            .as_ref()
            .map(|c| c.effective.clone())
            .unwrap_or_else(|| {
                EffectiveConfig::resolve(
                    &UserConfig::default(),
                    None,
                    &EnvOverrides::default(),
                    &CliOverrides::default(),
                )
                .expect("default EffectiveConfig resolves cleanly")
            });

        let status = status_report(&canonical_root, &effective_config).ok();
        let daemon_status = detect_daemon_status(&canonical_root, &effective_config);
        let ignore_summary = compute_ignore_summary(&canonical_root, &effective_config, status.as_ref());

        let repo_name = canonical_root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("panograph")
            .to_string();

        let worktree_label = status.as_ref().and_then(|st| match &st.checkout {
            GitCheckout::LinkedWorktree { worktree_name, .. } => Some(worktree_name.clone()),
            _ => None,
        });

        let theme = opts
            .theme
            .unwrap_or_else(|| detect_terminal_theme(MAX_OSC11_TIMEOUT));

        let map_result = engine.map(None)?;
        let contracts_report = engine.contracts(&ContractQuery::default())?;
        let dead_code = analyze_dead_code(&engine, DeadMode::Private);
        let unreachable_files = find_unreachable_files(&engine, OrphanMode::Src);
        let agent_tail = load_telemetry_tail(&canonical_root);

        let mut app = Self {
            repo_root: canonical_root,
            repo_name,
            worktree_label,
            engine,
            status,
            effective_config,
            daemon_status,
            active_view: opts.initial_view,
            theme,
            keymap: opts.keymap,
            no_color: opts.no_color,
            focused_pane: 0,
            zoomed: false,
            help_visible: false,
            should_quit: false,
            last_query_us: elapsed_us(start),
            status_toast: None,
            pending_action: None,
            search_query: opts.initial_query.unwrap_or_default(),
            search_mode: false,
            map_result,
            package_filter: None,
            include_tests: false,
            include_generated: false,
            explore_matches: Vec::new(),
            explore_selected_idx: 0,
            selected_callers: Vec::new(),
            selected_callees: Vec::new(),
            selected_hierarchy: None,
            selected_source_lines: Vec::new(),
            flow_result: FlowResult {
                paths: Vec::new(),
                dynamic_boundaries: Vec::new(),
                warnings: Vec::new(),
            },
            flow_selected_idx: 0,
            blast_result: None,
            simulate_active: false,
            simulation_report: None,
            diff_mode: opts.diff_mode,
            diff_files: Vec::new(),
            diff_symbols: Vec::new(),
            diff_broken_callers: Vec::new(),
            diff_drifted_contracts: Vec::new(),
            diff_affected_tests: Vec::new(),
            diff_selected_idx: 0,
            contracts_report,
            contract_kind_filter: None,
            contract_drift_only: false,
            contract_selected_idx: 0,
            contract_producer_lines: Vec::new(),
            contract_consumer_lines: Vec::new(),
            dead_code,
            unreachable_files,
            hygiene_tab: HygieneTab::DeadSymbols,
            hygiene_dead_mode: DeadMode::Private,
            hygiene_selected_idx: 0,
            hygiene_sim_report: None,
            ignore_summary,
            agent_tail,
            basket: ContextBasket::default(),
            basket_selected_idx: 0,
            last_osc52_payload: None,
            last_exported_packet_path: None,
            preview_visible: false,
            preview_text: None,
            browser_sync: None,
            browser_sync_url: None,
            last_synced_intents: Vec::new(),
        };

        app.refresh_explore_results();
        app.refresh_diff_data();
        app.refresh_contract_snippets();
        app.record_agent_event(
            "OK",
            "pano_tui",
            "init",
            app.last_query_us,
            format!(
                "{} sym · {} files · {}",
                app.engine.node_count(),
                app.engine.file_count(),
                app.daemon_status.as_str()
            ),
            false,
        );

        Ok(app)
    }

    /// Currently focused symbol detail (from View 1, View 3, View 5, or View 6).
    #[must_use]
    pub fn focused_symbol(&self) -> Option<&NodeDetail> {
        match self.active_view {
            ActiveView::ExploreMap | ActiveView::FlowBlast => self
                .explore_matches
                .get(self.explore_selected_idx)
                .map(|m| &m.detail),
            ActiveView::DiffSubtraction => self
                .diff_symbols
                .get(self.diff_selected_idx)
                .or_else(|| self.explore_matches.get(self.explore_selected_idx).map(|m| &m.detail)),
            ActiveView::Contracts => self
                .explore_matches
                .get(self.explore_selected_idx)
                .map(|m| &m.detail),
            ActiveView::Hygiene => self
                .explore_matches
                .get(self.explore_selected_idx)
                .map(|m| &m.detail),
            ActiveView::AgentBasket => self
                .basket
                .items()
                .get(self.basket_selected_idx)
                .and_then(|item| match &item.kind {
                    BasketItemKind::Symbol { detail } => Some(detail),
                    _ => None,
                })
                .or_else(|| self.explore_matches.get(self.explore_selected_idx).map(|m| &m.detail)),
        }
    }

    /// Selected `file:line` location for the bottom status bar and `$EDITOR` (`e`) jump.
    #[must_use]
    pub fn selected_location(&self) -> Option<(String, u32)> {
        match self.active_view {
            ActiveView::ExploreMap | ActiveView::FlowBlast => self
                .explore_matches
                .get(self.explore_selected_idx)
                .map(|m| (m.detail.file_path.clone(), m.detail.start_line.max(1))),
            ActiveView::DiffSubtraction => self
                .diff_symbols
                .get(self.diff_selected_idx)
                .map(|d| (d.file_path.clone(), d.start_line.max(1))),
            ActiveView::Contracts => {
                let filtered = self.filtered_contracts();
                filtered.get(self.contract_selected_idx).and_then(|g| {
                    g.producers
                        .first()
                        .or_else(|| g.consumers.first())
                        .or_else(|| g.migrations.first())
                        .or_else(|| g.schemas.first())
                        .map(|ep| (ep.file_path.clone(), ep.line.max(1)))
                })
            }
            ActiveView::Hygiene => match self.hygiene_tab {
                HygieneTab::DeadSymbols => self
                    .dead_code
                    .dead_symbols
                    .get(self.hygiene_selected_idx)
                    .map(|d| (d.file_path.clone(), d.start_line.max(1))),
                HygieneTab::OrphanFiles => self
                    .unreachable_files
                    .orphans
                    .get(self.hygiene_selected_idx)
                    .map(|o| (o.path.clone(), 1)),
            },
            ActiveView::AgentBasket => self
                .basket
                .items()
                .get(self.basket_selected_idx)
                .map(|i| (i.file_path.clone(), i.line.max(1))),
        }
    }

    /// Filtered contract groups active in View 4.
    #[must_use]
    pub fn filtered_contracts(&self) -> Vec<&ContractGroup> {
        self.contracts_report
            .groups
            .iter()
            .filter(|g| {
                if let Some(kind) = self.contract_kind_filter {
                    if g.contract_type != kind {
                        return false;
                    }
                }
                !(self.contract_drift_only && g.status != ContractStatus::Drift)
            })
            .collect()
    }

    /// Refresh View 1 search/entrypoint matches and dependent View 2 / source panes.
    pub fn refresh_explore_results(&mut self) {
        let start = Instant::now();
        let pkg_name_filter = self
            .package_filter
            .and_then(|idx| self.map_result.packages.get(idx))
            .map(|p| p.name.clone());

        let mut matches = if self.search_query.trim().is_empty() {
            self.collect_default_symbols()
        } else {
            let opts = FindOptions {
                limit: 50,
                include_tests: self.include_tests,
                include_generated: self.include_generated,
                include_flows: true,
                include_blast: true,
                ..FindOptions::default()
            };
            match self.engine.find(&self.search_query, &opts) {
                Ok(res) => {
                    if !res.flows.is_empty() {
                        self.flow_result = FlowResult {
                            paths: res.flows,
                            dynamic_boundaries: res.dynamic_boundaries,
                            warnings: res.warnings,
                        };
                    }
                    res.matches
                }
                Err(_) => Vec::new(),
            }
        };

        if let Some(ref pkg_name) = pkg_name_filter {
            matches.retain(|m| m.detail.pkg_name == *pkg_name);
        }
        if self.diff_mode && !self.diff_files.is_empty() {
            let diff_set: HashSet<&str> = self.diff_files.iter().map(String::as_str).collect();
            let filtered: Vec<RankedMatch> = matches
                .iter()
                .filter(|m| diff_set.contains(m.detail.file_path.as_str()))
                .cloned()
                .collect();
            if !filtered.is_empty() {
                matches = filtered;
            }
        }

        self.explore_matches = matches;
        if self.explore_selected_idx >= self.explore_matches.len() {
            self.explore_selected_idx = 0;
        }
        self.last_query_us = elapsed_us(start);
        self.refresh_selected_symbol_details();
    }

    fn collect_default_symbols(&self) -> Vec<RankedMatch> {
        let mut all: Vec<NodeDetail> = self
            .engine
            .all_live_node_ids()
            .into_iter()
            .filter_map(|nid| self.engine.get_node_detail(nid))
            .filter(|d| {
                !matches!(
                    d.kind,
                    NodeKind::File
                        | NodeKind::Module
                        | NodeKind::Import
                        | NodeKind::Export
                        | NodeKind::Parameter
                )
            })
            .filter(|d| self.include_tests || !d.is_test)
            .filter(|d| self.include_generated || !d.is_generated)
            .collect();

        all.sort_by(|a, b| {
            b.is_entrypoint
                .cmp(&a.is_entrypoint)
                .then_with(|| b.is_exported.cmp(&a.is_exported))
                .then_with(|| a.file_path.cmp(&b.file_path))
                .then_with(|| a.start_line.cmp(&b.start_line))
                .then_with(|| a.name.cmp(&b.name))
        });

        all.into_iter()
            .take(60)
            .enumerate()
            .map(|(idx, detail)| RankedMatch {
                score: 500 - (idx as i32),
                match_reasons: if detail.is_entrypoint {
                    vec!["entrypoint".to_string()]
                } else {
                    vec!["symbol".to_string()]
                },
                matched_lines: vec![detail.start_line],
                detail,
            })
            .collect()
    }

    /// Hydrate callers, callees, type hierarchy, source preview, flow, blast, and optional simulation
    /// for the currently selected symbol.
    pub fn refresh_selected_symbol_details(&mut self) {
        let Some(detail) = self
            .explore_matches
            .get(self.explore_selected_idx)
            .map(|m| m.detail.clone())
        else {
            self.selected_callers.clear();
            self.selected_callees.clear();
            self.selected_hierarchy = None;
            self.selected_source_lines.clear();
            self.blast_result = None;
            self.simulation_report = None;
            return;
        };

        let blast = self.engine.blast_nodes(&[detail.nid], 3);
        self.selected_callers = blast.direct_callers.clone();
        self.selected_callees = blast.callees.clone();
        self.selected_hierarchy = self.engine.implementations(&detail.name).ok();

        let src_start = detail.start_line.saturating_sub(2).max(1);
        let src_end = detail.end_line.max(detail.start_line.saturating_add(24));
        self.selected_source_lines = self
            .engine
            .read_source_lines(&detail.file_path, src_start, src_end)
            .unwrap_or_default();

        // Compute guarded flow from focused symbol to its deepest reachable callee (or from caller -> focused).
        let flow_opts = FlowOptions::default();
        let mut computed_flow = FlowResult {
            paths: Vec::new(),
            dynamic_boundaries: self
                .engine
                .demand_slice_boundaries(&[detail.nid], flow_opts.slice_budget),
            warnings: Vec::new(),
        };

        if let Some(target) = blast.callees.last() {
            let f = self
                .engine
                .flow_between_nodes(&[detail.nid], &[target.nid], &flow_opts);
            if !f.paths.is_empty() {
                computed_flow = f;
            }
        }
        if computed_flow.paths.is_empty() {
            if let Some(caller) = blast.direct_callers.first() {
                let f = self
                    .engine
                    .flow_between_nodes(&[caller.nid], &[detail.nid], &flow_opts);
                if !f.paths.is_empty() {
                    computed_flow = f;
                }
            }
        }
        if !computed_flow.paths.is_empty() || self.flow_result.paths.is_empty() {
            self.flow_result = computed_flow;
            if self.flow_selected_idx >= self.flow_result.paths.len() {
                self.flow_selected_idx = 0;
            }
        }

        self.blast_result = Some(blast);

        if self.simulate_active {
            self.run_active_simulation();
        } else {
            self.simulation_report = None;
        }

        if self.preview_visible {
            self.refresh_inline_preview();
        }

        if let Some(ref server) = self.browser_sync {
            let _ = server.push_event(SyncEvent::FocusNode {
                id: format!("sym-{}", detail.nid.raw()),
            });
        }
    }

    /// Run `<10 ms` in-memory `simulate_edit` on the active View 2 or View 5 target.
    pub fn run_active_simulation(&mut self) {
        let Some(detail) = self.focused_symbol().cloned() else {
            self.simulation_report = None;
            return;
        };
        let new_sig = format!("fn {}(__extra_param: &str)", detail.name);
        let edit = VirtualEdit::ChangeSig {
            symbol: detail.name.clone(),
            new_sig,
        };
        if let Ok(report) = simulate_edit(&self.engine, edit) {
            self.last_query_us = report.elapsed_us;
            self.record_agent_event(
                "OK",
                "pano_simulate",
                &format!("change_sig {}", detail.name),
                report.elapsed_us,
                report.summary.clone(),
                false,
            );
            self.simulation_report = Some(report);
        }
    }

    /// Run `<10 ms` safe-prune `simulate_edit(Remove)` on the selected View 5 Hygiene item.
    pub fn run_hygiene_simulation(&mut self) {
        if self.hygiene_tab != HygieneTab::DeadSymbols {
            self.hygiene_sim_report = None;
            return;
        }
        let Some(dead) = self.dead_code.dead_symbols.get(self.hygiene_selected_idx) else {
            self.hygiene_sim_report = None;
            return;
        };
        let edit = VirtualEdit::Remove {
            symbol: dead.name.clone(),
        };
        if let Ok(report) = simulate_edit(&self.engine, edit) {
            self.last_query_us = report.elapsed_us;
            self.hygiene_sim_report = Some(report);
        }
    }

    /// Refresh View 3 Diff Subtraction (`main..HEAD`) symbols, broken callers, drifted contracts,
    /// and TIA affected tests.
    pub fn refresh_diff_data(&mut self) {
        let mut changed = self.engine.git_diff_files(Some("main..HEAD"));
        if changed.is_empty() {
            changed = self.engine.git_diff_files(None);
        }
        self.diff_files = changed;

        let diff_set: HashSet<&str> = self.diff_files.iter().map(String::as_str).collect();
        let mut syms: Vec<NodeDetail> = self
            .engine
            .all_live_node_ids()
            .into_iter()
            .filter_map(|nid| self.engine.get_node_detail(nid))
            .filter(|d| diff_set.contains(d.file_path.as_str()))
            .filter(|d| !matches!(d.kind, NodeKind::File | NodeKind::Import | NodeKind::Export))
            .collect();
        syms.sort_by(|a, b| a.file_path.cmp(&b.file_path).then_with(|| a.start_line.cmp(&b.start_line)));

        let seed_nids: Vec<NodeId> = syms.iter().map(|s| s.nid).collect();
        let mut broken = Vec::new();
        for sym in syms.iter().take(12) {
            if let Ok(sim) = simulate_edit(
                &self.engine,
                VirtualEdit::ChangeSig {
                    symbol: sym.name.clone(),
                    new_sig: format!("fn {}(__changed: ())", sym.name),
                },
            ) {
                broken.extend(sim.broken_callers);
            }
        }
        broken.sort_by(|a, b| a.file_path.cmp(&b.file_path).then_with(|| a.line.cmp(&b.line)));
        broken.dedup_by(|a, b| a.nid == b.nid && a.line == b.line);

        self.diff_drifted_contracts = self
            .contracts_report
            .groups
            .iter()
            .filter(|g| g.status == ContractStatus::Drift)
            .cloned()
            .collect();

        self.diff_affected_tests = if seed_nids.is_empty() {
            Vec::new()
        } else {
            tia_for_symbols(&self.engine, &seed_nids, 3).affected_tests
        };

        self.diff_symbols = syms;
        self.diff_broken_callers = broken;
        if self.diff_selected_idx >= self.diff_symbols.len() {
            self.diff_selected_idx = 0;
        }
    }

    /// Refresh View 4 producer and consumer source snippets for the selected contract group.
    pub fn refresh_contract_snippets(&mut self) {
        let (producer_lines, consumer_lines) = {
            let filtered = self.filtered_contracts();
            match filtered.get(self.contract_selected_idx).copied() {
                None => (Vec::new(), Vec::new()),
                Some(group) => {
                    let prod = group
                        .producers
                        .first()
                        .or_else(|| group.migrations.first())
                        .or_else(|| group.schemas.first())
                        .and_then(|ep| {
                            let s = ep.line.saturating_sub(2).max(1);
                            let e = ep.line.saturating_add(12);
                            self.engine.read_source_lines(&ep.file_path, s, e)
                        })
                        .unwrap_or_default();

                    let cons = group
                        .consumers
                        .first()
                        .and_then(|ep| {
                            let s = ep.line.saturating_sub(2).max(1);
                            let e = ep.line.saturating_add(12);
                            self.engine.read_source_lines(&ep.file_path, s, e)
                        })
                        .unwrap_or_default();

                    (prod, cons)
                }
            }
        };

        self.contract_producer_lines = producer_lines;
        self.contract_consumer_lines = consumer_lines;
    }

    /// Build a deterministic `pano_viz::VizGraph` from the active TUI view and run 6-stage layout.
    #[must_use]
    pub fn build_viz_graph(&self) -> VizGraph {
        let mode = match self.active_view {
            ActiveView::ExploreMap | ActiveView::Hygiene | ActiveView::AgentBasket => {
                VizMode::Explore
            }
            ActiveView::FlowBlast => VizMode::Flow,
            ActiveView::DiffSubtraction => VizMode::Diff,
            ActiveView::Contracts => VizMode::Contracts,
        };

        let mut packages_map: BTreeMap<u32, CompoundPackage> = BTreeMap::new();
        for pkg in &self.map_result.packages {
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
                    is_island: pkg.direct_dependents == 0 && self.map_result.packages.len() > 1,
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
                    name: self.repo_name.clone(),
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

        let diff_file_set: HashSet<&str> = self.diff_files.iter().map(String::as_str).collect();
        let mut cards = Vec::new();
        let mut nid_to_card_id: HashMap<NodeId, String> = HashMap::new();

        for m in self.explore_matches.iter().take(DEFAULT_VIEWPORT_BUDGET) {
            let d = &m.detail;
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

            let diff_status = if diff_file_set.contains(d.file_path.as_str()) {
                DiffStatus::Modified
            } else {
                DiffStatus::Unchanged
            };

            let in_port = TypedPort::new(
                format!("{card_id}-in"),
                PortSide::In,
                PortKind::Call,
                "in",
                d.start_line,
            );
            let out_port = TypedPort::new(
                format!("{card_id}-out"),
                PortSide::Out,
                PortKind::Call,
                "out",
                d.end_line,
            );

            cards.push(ComponentCard {
                id: card_id.clone(),
                package_id: pkg_id,
                title: d.name.clone(),
                kind: d.kind,
                file_path: d.file_path.clone(),
                line_start: d.start_line,
                line_end: d.end_line,
                signature: d
                    .signature
                    .clone()
                    .unwrap_or_else(|| d.qualified_name.clone()),
                ports: vec![in_port, out_port],
                effects: Vec::new(),
                diff_status,
                test_status: TestStatus::Untested,
                fan_in: self.engine.reverse_neighbors(d.nid).len() as u32,
                fan_out: self.engine.forward_neighbors(d.nid).len() as u32,
                folded_members: 0,
                relevance: (m.score.max(1) as f32) / 500.0,
                hidden_by_diff: false,
                hidden_by_budget: false,
                rect: None,
            });
            nid_to_card_id.insert(d.nid, card_id);
        }

        let mut pills = Vec::new();
        let mut seen_pairs: HashSet<(String, String)> = HashSet::new();
        for (&src_nid, src_card) in &nid_to_card_id {
            for edge in self.engine.forward_neighbors(src_nid) {
                if edge.kind == EdgeKind::Contains {
                    continue;
                }
                if let Some(dst_card) = nid_to_card_id.get(&edge.peer) {
                    if src_card == dst_card {
                        continue;
                    }
                    if !seen_pairs.insert((src_card.clone(), dst_card.clone())) {
                        continue;
                    }
                    let pill_id = format!("pill-{}-{}", pills.len() + 1, edge.kind.as_str());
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
                            file_path: self
                                .engine
                                .get_node_detail(src_nid)
                                .map(|d| d.file_path)
                                .unwrap_or_default(),
                            line: edge.callsite_line,
                            label: edge.kind.as_str().to_string(),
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
            }
        }

        let boundaries: Vec<DynamicBoundaryCap> = self
            .flow_result
            .dynamic_boundaries
            .iter()
            .enumerate()
            .filter_map(|(idx, b)| {
                let parent = nid_to_card_id.get(&b.at_nid)?;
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

        let focus_card_id = self
            .focused_symbol()
            .map(|d| format!("sym-{}", d.nid.raw()));

        let mut graph = VizGraph {
            schema_version: VIZ_SCHEMA_VERSION,
            repo_name: self.repo_name.clone(),
            mode,
            base_ref: self.diff_mode.then(|| "main".to_string()),
            head_ref: "HEAD".to_string(),
            viewport_budget: DEFAULT_VIEWPORT_BUDGET,
            focus_card_id,
            diff_only: self.diff_mode,
            show_transitive_shortcuts: false,
            packages: packages_map.into_values().collect(),
            cards,
            pills,
            boundaries,
            stats: VizStats::default(),
        };
        layout_graph(&mut graph);
        graph
    }

    /// Render the inline `pano-viz` preview buffer (`v`).
    pub fn refresh_inline_preview(&mut self) {
        let graph = self.build_viz_graph();
        let preview = render_terminal_preview(
            &graph,
            TerminalRenderOptions {
                protocol: TerminalProtocol::UnicodeHalfBlock,
                theme: self.theme.to_viz_theme(),
                pixel_width: 480,
                pixel_height: 240,
                cols: 68,
                rows: 16,
                no_color: true,
            },
        );
        self.preview_text = Some(preview);
    }

    /// Toggle inline `pano-viz` preview overlay (`v`).
    pub fn toggle_inline_preview(&mut self) {
        self.preview_visible = !self.preview_visible;
        if self.preview_visible {
            self.refresh_inline_preview();
            self.status_toast = Some("Inline pano-viz preview open (v to close)".to_string());
        } else {
            self.status_toast = Some("Inline pano-viz preview closed".to_string());
        }
    }

    /// Start or stop the zero-`tokio` `127.0.0.1:0` [`BrowserSyncServer`] (`g`).
    pub fn toggle_browser_sync(&mut self) -> Result<(), TuiError> {
        if self.browser_sync.take().is_some() {
            self.browser_sync_url = None;
            self.status_toast = Some("Browser sync stopped".to_string());
            return Ok(());
        }

        let graph = self.build_viz_graph();
        let server = BrowserSyncServer::start(graph, self.theme.to_viz_theme())?;
        let url = server.url();
        self.browser_sync_url = Some(url.clone());
        self.browser_sync = Some(server);
        self.status_toast = Some(format!("Browser sync live: {url}"));
        Ok(())
    }

    /// Poll `BrowserSyncServer::try_recv_intent()` on every frame and apply incoming browser actions
    /// bidirectionally into the TUI state.
    pub fn poll_browser_intents(&mut self) -> Vec<BrowserIntent> {
        let mut received = Vec::new();
        if let Some(ref server) = self.browser_sync {
            while let Ok(intent) = server.try_recv_intent() {
                received.push(intent);
            }
        }

        for intent in &received {
            self.apply_browser_intent(intent);
        }
        if !received.is_empty() {
            self.last_synced_intents.extend(received.iter().cloned());
        }
        received
    }

    /// Apply a single [`BrowserIntent`] received from the browser sync server to TUI state.
    pub fn apply_browser_intent(&mut self, intent: &BrowserIntent) {
        match intent.op {
            IntentOp::Focus => {
                if let Some(idx) = self.find_explore_index_by_card_id(&intent.id) {
                    self.explore_selected_idx = idx;
                    self.refresh_selected_symbol_details();
                    self.status_toast = Some(format!("Browser focused {}", intent.id));
                }
            }
            IntentOp::StageBasket => {
                if let Some(idx) = self.find_explore_index_by_card_id(&intent.id) {
                    self.explore_selected_idx = idx;
                    self.stage_current_selection();
                    self.status_toast = Some(format!("Browser staged {}", intent.id));
                }
            }
            IntentOp::OpenEditor => {
                if let Some(idx) = self.find_explore_index_by_card_id(&intent.id) {
                    if let Some(m) = self.explore_matches.get(idx) {
                        self.pending_action = Some(PendingAction::OpenEditor {
                            file_path: self.repo_root.join(&m.detail.file_path),
                            line: m.detail.start_line.max(1),
                        });
                    }
                }
            }
            IntentOp::TogglePkg => {
                if let Some(raw_pkg) = intent
                    .id
                    .strip_prefix("pkg-")
                    .and_then(|s| s.parse::<u32>().ok())
                {
                    let idx = self
                        .map_result
                        .packages
                        .iter()
                        .position(|p| p.pkg_id.raw() == raw_pkg);
                    self.package_filter = if self.package_filter == idx {
                        None
                    } else {
                        idx
                    };
                    self.refresh_explore_results();
                    if let Some(ref server) = self.browser_sync {
                        server.update_graph(self.build_viz_graph());
                    }
                }
            }
        }
    }

    fn find_explore_index_by_card_id(&self, card_id: &str) -> Option<usize> {
        if let Some(raw_nid) = card_id
            .strip_prefix("sym-")
            .and_then(|s| s.parse::<u32>().ok())
        {
            return self
                .explore_matches
                .iter()
                .position(|m| m.detail.nid.raw() == raw_nid);
        }
        self.explore_matches
            .iter()
            .position(|m| m.detail.name == card_id || m.detail.qualified_name == card_id)
    }

    /// Stage or unstage the currently focused item from ANY of the 6 views (`Space`).
    pub fn stage_current_selection(&mut self) {
        let candidate = match self.active_view {
            ActiveView::ExploreMap => self.explore_matches.get(self.explore_selected_idx).map(|m| {
                let mode = InclusionMode::Body;
                let kind = BasketItemKind::Symbol {
                    detail: m.detail.clone(),
                };
                let estimated_tokens = BasketItem::estimate_tokens(&kind, mode);
                BasketItem {
                    key: format!("sym:{}", m.detail.nid.raw()),
                    title: m.detail.qualified_name.clone(),
                    file_path: m.detail.file_path.clone(),
                    line: m.detail.start_line,
                    mode,
                    kind,
                    estimated_tokens,
                }
            }),
            ActiveView::FlowBlast => {
                if let Some(path) = self.flow_result.paths.get(self.flow_selected_idx) {
                    let label = format_flow_label(path);
                    let first_file = path
                        .hops
                        .first()
                        .map(|h| h.from_file.clone())
                        .unwrap_or_default();
                    let first_line = path.hops.first().map(|h| h.from_line).unwrap_or(1);
                    let mode = InclusionMode::Body;
                    let kind = BasketItemKind::Flow {
                        label: label.clone(),
                        path: path.clone(),
                    };
                    let estimated_tokens = BasketItem::estimate_tokens(&kind, mode);
                    Some(BasketItem {
                        key: format!("flow:{label}"),
                        title: label,
                        file_path: first_file,
                        line: first_line,
                        mode,
                        kind,
                        estimated_tokens,
                    })
                } else {
                    self.explore_matches.get(self.explore_selected_idx).map(|m| {
                        let mode = InclusionMode::Body;
                        let kind = BasketItemKind::Symbol {
                            detail: m.detail.clone(),
                        };
                        let estimated_tokens = BasketItem::estimate_tokens(&kind, mode);
                        BasketItem {
                            key: format!("sym:{}", m.detail.nid.raw()),
                            title: m.detail.qualified_name.clone(),
                            file_path: m.detail.file_path.clone(),
                            line: m.detail.start_line,
                            mode,
                            kind,
                            estimated_tokens,
                        }
                    })
                }
            }
            ActiveView::DiffSubtraction => self.diff_symbols.get(self.diff_selected_idx).map(|d| {
                let mode = InclusionMode::Body;
                let kind = BasketItemKind::Symbol { detail: d.clone() };
                let estimated_tokens = BasketItem::estimate_tokens(&kind, mode);
                BasketItem {
                    key: format!("sym:{}", d.nid.raw()),
                    title: d.qualified_name.clone(),
                    file_path: d.file_path.clone(),
                    line: d.start_line,
                    mode,
                    kind,
                    estimated_tokens,
                }
            }),
            ActiveView::Contracts => {
                let filtered = self.filtered_contracts();
                filtered.get(self.contract_selected_idx).map(|g| {
                    let ep = g
                        .producers
                        .first()
                        .or_else(|| g.consumers.first())
                        .or_else(|| g.migrations.first());
                    let file_path = ep.map(|e| e.file_path.clone()).unwrap_or_default();
                    let line = ep.map(|e| e.line).unwrap_or(1);
                    let mode = InclusionMode::Body;
                    let kind = BasketItemKind::Contract { group: (*g).clone() };
                    let estimated_tokens = BasketItem::estimate_tokens(&kind, mode);
                    BasketItem {
                        key: format!("cntr:{}:{}", g.contract_type.as_str(), g.key),
                        title: format!("{} {}", g.contract_type.as_str(), g.key),
                        file_path,
                        line,
                        mode,
                        kind,
                        estimated_tokens,
                    }
                })
            }
            ActiveView::Hygiene => match self.hygiene_tab {
                HygieneTab::DeadSymbols => self
                    .dead_code
                    .dead_symbols
                    .get(self.hygiene_selected_idx)
                    .map(|d| {
                        let mode = InclusionMode::Body;
                        let kind = BasketItemKind::Hygiene {
                            label: d.qualified_name.clone(),
                            file_path: d.file_path.clone(),
                            line: d.start_line,
                            is_orphan_file: false,
                        };
                        let estimated_tokens = BasketItem::estimate_tokens(&kind, mode);
                        BasketItem {
                            key: format!("dead:{}", d.nid.raw()),
                            title: format!("dead {}", d.qualified_name),
                            file_path: d.file_path.clone(),
                            line: d.start_line,
                            mode,
                            kind,
                            estimated_tokens,
                        }
                    }),
                HygieneTab::OrphanFiles => self
                    .unreachable_files
                    .orphans
                    .get(self.hygiene_selected_idx)
                    .map(|o| {
                        let mode = InclusionMode::Tree;
                        let kind = BasketItemKind::Hygiene {
                            label: o.path.clone(),
                            file_path: o.path.clone(),
                            line: 1,
                            is_orphan_file: true,
                        };
                        let estimated_tokens = BasketItem::estimate_tokens(&kind, mode);
                        BasketItem {
                            key: format!("orphan:{}", o.file_id.raw()),
                            title: format!("orphan {}", o.path),
                            file_path: o.path.clone(),
                            line: 1,
                            mode,
                            kind,
                            estimated_tokens,
                        }
                    }),
            },
            ActiveView::AgentBasket => {
                // Pressing Space in View 6 removes the currently selected Basket item.
                if let Some(removed) = self.basket.remove_at(self.basket_selected_idx) {
                    if self.basket_selected_idx >= self.basket.len() && !self.basket.is_empty() {
                        self.basket_selected_idx = self.basket.len() - 1;
                    }
                    self.push_basket_sync();
                    self.status_toast = Some(format!("Unstaged {}", removed.title));
                }
                return;
            }
        };

        if let Some(item) = candidate {
            let title = item.title.clone();
            let staged = self.basket.toggle(item);
            if self.basket_selected_idx >= self.basket.len() && !self.basket.is_empty() {
                self.basket_selected_idx = self.basket.len() - 1;
            }
            self.push_basket_sync();
            self.status_toast = Some(if staged {
                format!("Staged `{title}` ({} items in Basket)", self.basket.len())
            } else {
                format!("Unstaged `{title}` ({} items in Basket)", self.basket.len())
            });
        }
    }

    fn push_basket_sync(&self) {
        if let Some(ref server) = self.browser_sync {
            let _ = server.push_event(SyncEvent::BasketUpdate {
                count: self.basket.len(),
                tokens_estimate: self.basket.total_tokens_estimate(),
            });
        }
    }

    /// Render the lossless `PATHS: @1=` Context Packet and encode OSC-52 (+ system clipboard fallback).
    pub fn yank_packet(&mut self) -> String {
        let packet = self.basket.render_packet(&self.engine);
        let in_tmux = std::env::var_os("TMUX").is_some();
        let osc52 = encode_osc52(&packet, in_tmux);
        self.last_osc52_payload = Some(osc52.clone());
        self.pending_action = Some(PendingAction::EmitOsc52(osc52));
        let sys_ok = try_system_clipboard_copy(&packet);
        self.status_toast = Some(format!(
            "Copied lossless @1= packet ({} chars · ~{} tok · OSC-52{})",
            packet.len(),
            self.basket.total_tokens_estimate(),
            if sys_ok { " + clipboard" } else { "" }
        ));
        packet
    }

    /// Export the lossless `PATHS: @1=` Context Packet to `<repo_root>/.panograph-packet.txt`.
    pub fn export_packet_file(&mut self) -> Result<PathBuf, TuiError> {
        let packet = self.basket.render_packet(&self.engine);
        let path = self.repo_root.join(".panograph-packet.txt");
        fs::write(&path, &packet)?;
        self.last_exported_packet_path = Some(path.clone());
        self.status_toast = Some(format!(
            "Exported {} ({} bytes)",
            path.file_name().and_then(|s| s.to_str()).unwrap_or(".panograph-packet.txt"),
            packet.len()
        ));
        Ok(path)
    }

    /// Handle a keyboard event cleanly across all 6 views (Vim + CUA arrows).
    pub fn handle_key(&mut self, key: KeyEvent) {
        // Ctrl+C always quits cleanly.
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }

        // Ctrl+K opens fuzzy search from anywhere.
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('k') {
            self.active_view = ActiveView::ExploreMap;
            self.search_mode = true;
            return;
        }

        // Active fuzzy search input mode (`/`).
        if self.search_mode {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => {
                    self.search_mode = false;
                }
                KeyCode::Backspace => {
                    self.search_query.pop();
                    self.refresh_explore_results();
                }
                KeyCode::Char(c) => {
                    self.search_query.push(c);
                    self.refresh_explore_results();
                }
                _ => {}
            }
            return;
        }

        // Dismiss help modal on Esc or `?`.
        if self.help_visible && matches!(key.code, KeyCode::Esc | KeyCode::Char('?' | 'q')) {
            self.help_visible = false;
            return;
        }

        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Esc => {
                if self.preview_visible {
                    self.preview_visible = false;
                } else if self.zoomed {
                    self.zoomed = false;
                } else {
                    self.status_toast = None;
                }
            }
            KeyCode::Char(c @ '1'..='6') => {
                if let Some(view) = ActiveView::from_digit(c) {
                    self.active_view = view;
                    self.focused_pane = 0;
                    if view == ActiveView::Contracts {
                        self.refresh_contract_snippets();
                    }
                    if self.preview_visible {
                        self.refresh_inline_preview();
                    }
                }
            }
            KeyCode::Char('/') => {
                self.active_view = ActiveView::ExploreMap;
                self.search_mode = true;
            }
            KeyCode::Char('j') if self.keymap == KeymapMode::Vim => self.move_selection(1),
            KeyCode::Down => self.move_selection(1),
            KeyCode::Char('k') if self.keymap == KeymapMode::Vim => self.move_selection(-1),
            KeyCode::Up => self.move_selection(-1),
            KeyCode::Char('h') if self.keymap == KeymapMode::Vim => {
                self.focused_pane = self.focused_pane.saturating_sub(1);
            }
            KeyCode::Left => {
                self.focused_pane = self.focused_pane.saturating_sub(1);
            }
            KeyCode::Char('l') if self.keymap == KeymapMode::Vim => {
                self.focused_pane = (self.focused_pane + 1) % 3;
            }
            KeyCode::Right | KeyCode::Tab => {
                self.focused_pane = (self.focused_pane + 1) % 3;
            }
            KeyCode::BackTab => {
                self.focused_pane = if self.focused_pane == 0 {
                    2
                } else {
                    self.focused_pane - 1
                };
            }
            KeyCode::Char(' ') => self.stage_current_selection(),
            KeyCode::Char('m') => {
                if self.active_view == ActiveView::AgentBasket {
                    if let Some(next) = self.basket.cycle_mode_at(self.basket_selected_idx) {
                        self.push_basket_sync();
                        self.status_toast =
                            Some(format!("Basket item mode -> {}", next.badge()));
                    }
                } else if let Some(sym) = self.focused_symbol() {
                    let key_str = format!("sym:{}", sym.nid.raw());
                    if let Some(next) = self.basket.cycle_mode_by_key(&key_str) {
                        self.push_basket_sync();
                        self.status_toast =
                            Some(format!("Basket item mode -> {}", next.badge()));
                    }
                }
            }
            KeyCode::Char('y') => {
                let _ = self.yank_packet();
            }
            KeyCode::Char('p') => {
                if let Err(err) = self.export_packet_file() {
                    self.status_toast = Some(format!("Export failed: {err}"));
                }
            }
            KeyCode::Char('d') => {
                self.diff_mode = !self.diff_mode;
                self.refresh_diff_data();
                self.refresh_explore_results();
                if let Some(ref server) = self.browser_sync {
                    let _ = server.push_event(SyncEvent::ToggleDiff {
                        diff_only: self.diff_mode,
                    });
                }
                self.status_toast = Some(if self.diff_mode {
                    format!(
                        "Diff Subtraction ON (main..HEAD · {} files)",
                        self.diff_files.len()
                    )
                } else {
                    "Diff Subtraction OFF".to_string()
                });
            }
            KeyCode::Char('t') => {
                self.theme = self.theme.toggle();
                if self.preview_visible {
                    self.refresh_inline_preview();
                }
                self.status_toast = Some(format!("Theme switched to {}", self.theme.label()));
            }
            KeyCode::Char('s') => match self.active_view {
                ActiveView::FlowBlast => {
                    self.simulate_active = !self.simulate_active;
                    if self.simulate_active {
                        self.run_active_simulation();
                    } else {
                        self.simulation_report = None;
                    }
                }
                ActiveView::Hygiene => {
                    self.run_hygiene_simulation();
                }
                _ => {
                    self.active_view = ActiveView::FlowBlast;
                    self.simulate_active = true;
                    self.run_active_simulation();
                }
            },
            KeyCode::Char('e') => {
                if let Some((rel, line)) = self.selected_location() {
                    self.pending_action = Some(PendingAction::OpenEditor {
                        file_path: self.repo_root.join(rel),
                        line,
                    });
                }
            }
            KeyCode::Char('v') => self.toggle_inline_preview(),
            KeyCode::Char('g') => {
                if let Err(err) = self.toggle_browser_sync() {
                    self.status_toast = Some(format!("Browser sync failed: {err}"));
                }
            }
            KeyCode::Char('z') => self.zoomed = !self.zoomed,
            KeyCode::Char('?') => self.help_visible = !self.help_visible,
            KeyCode::Char('f') => match self.active_view {
                ActiveView::ExploreMap => {
                    let pkg_count = self.map_result.packages.len();
                    if pkg_count > 0 {
                        self.package_filter = match self.package_filter {
                            None => Some(0),
                            Some(i) if i + 1 < pkg_count => Some(i + 1),
                            Some(_) => None,
                        };
                        self.refresh_explore_results();
                    }
                }
                ActiveView::Contracts => {
                    self.contract_drift_only = !self.contract_drift_only;
                    self.contract_selected_idx = 0;
                    self.refresh_contract_snippets();
                }
                _ => {}
            },
            KeyCode::Char('o') if self.active_view == ActiveView::Hygiene => {
                self.hygiene_tab = match self.hygiene_tab {
                    HygieneTab::DeadSymbols => HygieneTab::OrphanFiles,
                    HygieneTab::OrphanFiles => HygieneTab::DeadSymbols,
                };
                self.hygiene_selected_idx = 0;
                self.hygiene_sim_report = None;
            }
            KeyCode::Char('C') if self.active_view == ActiveView::AgentBasket => {
                self.basket.clear();
                self.basket_selected_idx = 0;
                self.push_basket_sync();
                self.status_toast = Some("Cleared Context-Packet Basket".to_string());
            }
            KeyCode::Delete | KeyCode::Backspace if self.active_view == ActiveView::AgentBasket => {
                if let Some(removed) = self.basket.remove_at(self.basket_selected_idx) {
                    if self.basket_selected_idx >= self.basket.len() && !self.basket.is_empty() {
                        self.basket_selected_idx = self.basket.len() - 1;
                    }
                    self.push_basket_sync();
                    self.status_toast = Some(format!("Removed {}", removed.title));
                }
            }
            _ => {}
        }
    }

    /// Handle SGR mouse clicks (view tab strip + pane focus) and scroll wheel navigation.
    pub fn handle_mouse(&mut self, mouse: MouseEvent, terminal_width: u16) {
        match mouse.kind {
            MouseEventKind::ScrollDown => self.move_selection(1),
            MouseEventKind::ScrollUp => self.move_selection(-1),
            MouseEventKind::Down(MouseButton::Left) => {
                // Row 1 is the top view tab strip (`1 Explore .. 6 Agent & Basket`).
                if mouse.row == 1 {
                    let tab_width = (terminal_width / 7).max(10);
                    let idx = (mouse.column / tab_width) as usize;
                    if let Some(&view) = ActiveView::ALL.get(idx) {
                        self.active_view = view;
                        self.focused_pane = 0;
                    }
                } else if mouse.row >= 2 && terminal_width > 0 {
                    let third = (terminal_width / 3).max(1);
                    self.focused_pane = ((mouse.column / third) as u8).min(2);
                }
            }
            _ => {}
        }
    }

    fn move_selection(&mut self, delta: isize) {
        match self.active_view {
            ActiveView::ExploreMap => {
                let len = self.explore_matches.len();
                if let Some(next) = step_index(self.explore_selected_idx, len, delta) {
                    self.explore_selected_idx = next;
                    self.refresh_selected_symbol_details();
                }
            }
            ActiveView::FlowBlast => {
                let len = self.flow_result.paths.len();
                if let Some(next) = step_index(self.flow_selected_idx, len, delta) {
                    self.flow_selected_idx = next;
                }
            }
            ActiveView::DiffSubtraction => {
                let len = self.diff_symbols.len();
                if let Some(next) = step_index(self.diff_selected_idx, len, delta) {
                    self.diff_selected_idx = next;
                }
            }
            ActiveView::Contracts => {
                let len = self.filtered_contracts().len();
                if let Some(next) = step_index(self.contract_selected_idx, len, delta) {
                    self.contract_selected_idx = next;
                    self.refresh_contract_snippets();
                }
            }
            ActiveView::Hygiene => {
                let len = match self.hygiene_tab {
                    HygieneTab::DeadSymbols => self.dead_code.dead_symbols.len(),
                    HygieneTab::OrphanFiles => self.unreachable_files.orphans.len(),
                };
                if let Some(next) = step_index(self.hygiene_selected_idx, len, delta) {
                    self.hygiene_selected_idx = next;
                    self.hygiene_sim_report = None;
                }
            }
            ActiveView::AgentBasket => {
                let len = self.basket.len();
                if let Some(next) = step_index(self.basket_selected_idx, len, delta) {
                    self.basket_selected_idx = next;
                }
            }
        }
    }

    fn record_agent_event(
        &mut self,
        status: &str,
        tool: &str,
        query: &str,
        elapsed_us: u64,
        note: String,
        is_fallback: bool,
    ) {
        self.agent_tail.insert(
            0,
            AgentTailEntry {
                timestamp: "live".to_string(),
                status: status.to_string(),
                tool: tool.to_string(),
                query: query.to_string(),
                latency_ms: (elapsed_us as f64) / 1000.0,
                note,
                is_fallback,
            },
        );
        self.agent_tail.truncate(50);
    }

    /// Summary of total non-zero exclusion counts across all 18 `ExclusionBucket`s.
    #[must_use]
    pub fn top_exclusion_buckets(&self) -> Vec<(ExclusionBucket, usize)> {
        let mut pairs: Vec<(ExclusionBucket, usize)> = self
            .dead_code
            .exclusions
            .iter()
            .map(|(&b, &c)| (b, c))
            .collect();
        pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        pairs
    }

    /// Total symbol and edge counts for header display.
    #[must_use]
    pub fn header_counts(&self) -> (usize, usize) {
        let syms = self.engine.node_count();
        let edges = self
            .status
            .as_ref()
            .and_then(|st| match &st.index {
                IndexState::Panograph(p) => p.graph_stats.as_ref().map(|g| g.edge_count as usize),
                IndexState::LegacyCodegraph(l) => Some(l.edge_count as usize),
                IndexState::NotIndexed => None,
            })
            .unwrap_or(self.map_result.file_edges.len());
        (syms, edges)
    }

    /// Evidence tag string for [`TestEvidence`].
    #[must_use]
    pub const fn evidence_tag(evidence: TestEvidence) -> &'static str {
        match evidence {
            TestEvidence::Observed => "[OBS]",
            TestEvidence::Static => "[STA]",
            TestEvidence::Both => "[OBS+STA]",
        }
    }
}

fn step_index(current: usize, len: usize, delta: isize) -> Option<usize> {
    if len == 0 {
        return None;
    }
    let next = if delta >= 0 {
        (current + delta as usize).min(len - 1)
    } else {
        current.saturating_sub(delta.unsigned_abs())
    };
    Some(next)
}

fn format_flow_label(path: &FlowPath) -> String {
    match (path.hops.first(), path.hops.last()) {
        (Some(first), Some(last)) => {
            format!("{} -> {} ({} hops)", first.from_name, last.to_name, path.hops.len())
        }
        _ => "empty flow".to_string(),
    }
}

fn detect_daemon_status(repo_root: &Path, cfg: &EffectiveConfig) -> DaemonStatus {
    if cfg.daemon.mode == DaemonMode::Off {
        return DaemonStatus::Off;
    }
    let pano_dir = repo_root.join(".panograph");
    if pano_dir.join("daemon.sock").exists() || pano_dir.join("daemon.pid").exists() {
        DaemonStatus::Warm
    } else {
        DaemonStatus::Off
    }
}

fn compute_ignore_summary(
    repo_root: &Path,
    cfg: &EffectiveConfig,
    status: Option<&StatusReport>,
) -> IgnoreSummary {
    let mut summary = IgnoreSummary {
        sources: status
            .map(|s| s.active_ignore_sources.clone())
            .unwrap_or_default(),
        excluded_count: 0,
        ignore_fingerprint: status
            .map(|s| s.ignore_fingerprint.clone())
            .unwrap_or_default(),
    };

    if let Ok(discovery) = discover_repo(repo_root) {
        if let Ok(stack) =
            IgnoreStack::from_effective_config(discovery.root(), discovery.common_dir(), cfg)
        {
            if summary.sources.is_empty() {
                summary.sources = stack.active_sources();
            }
            if let Ok(walk) = stack.walk_files() {
                summary.excluded_count = walk.excluded_count;
                if summary.sources.is_empty() {
                    summary.sources = walk.active_sources;
                }
            }
        }
    }

    summary
}

fn load_telemetry_tail(repo_root: &Path) -> Vec<AgentTailEntry> {
    let path = repo_root.join(".panograph").join("telemetry.jsonl");
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for line in raw.lines().rev().take(30) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
            let tool = val
                .get("tool")
                .and_then(|v| v.as_str())
                .unwrap_or("pano_query")
                .to_string();
            let query = val
                .get("query")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let status = val
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("OK")
                .to_string();
            let latency_ms = val
                .get("latency_ms")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let is_fallback = val
                .get("fallback")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let ts = val
                .get("ts")
                .and_then(|v| v.as_str())
                .unwrap_or("recent")
                .to_string();
            let note = val
                .get("note")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            entries.push(AgentTailEntry {
                timestamp: ts,
                status,
                tool,
                query,
                latency_ms,
                note,
                is_fallback,
            });
        }
    }
    entries
}

fn elapsed_us(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX)
}
