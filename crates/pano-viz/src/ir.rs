//! Typed Compound Sugiyama Port-Graph Intermediate Representation (`VizGraph`)
//! and WCAG AA Paper/Ink palette tokens.

use pano_core::NodeKind;
use serde::{Deserialize, Serialize};

/// Current schema version for serialized [`VizGraph`] payloads.
pub const VIZ_SCHEMA_VERSION: u16 = 1;

/// Default hard viewport card budget (Anti-Hairball Rule 1).
pub const DEFAULT_VIEWPORT_BUDGET: usize = 18;

/// Snap a coordinate or dimension to `0.5px` increments with `-0.0` normalized to `0.0`
/// to guarantee cross-platform IEEE-754 bit determinism.
#[must_use]
pub fn round_half(value: f32) -> f32 {
    let rounded = (value * 2.0).round() * 0.5;
    if rounded == 0.0 { 0.0 } else { rounded }
}

/// Format a `0.5px`-snapped coordinate deterministically without trailing `.0` or `-0`.
#[must_use]
pub fn fmt_px(value: f32) -> String {
    let v = round_half(value);
    if (v - v.trunc()).abs() < 0.01 {
        format!("{}", v as i64)
    } else {
        format!("{v:.1}")
    }
}

/// High-level visualization mode controlling orientation and anti-hairball rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VizMode {
    Explore,
    Flow,
    Diff,
    Contracts,
}

impl VizMode {
    /// Human-readable uppercase badge label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Explore => "EXPLORE",
            Self::Flow => "FLOW",
            Self::Diff => "DIFF",
            Self::Contracts => "CONTRACTS",
        }
    }

    /// Primary layout orientation (`LR` for Flow/Contracts, `TB` for Explore/Diff).
    #[must_use]
    pub const fn is_left_to_right(self) -> bool {
        matches!(self, Self::Flow | Self::Contracts)
    }
}

/// Structural diff classification for packages, cards, ports, and bundled call pills.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum DiffStatus {
    #[default]
    Unchanged,
    Added,
    Modified,
    Removed,
    Broken,
}

impl DiffStatus {
    /// Monotonic severity used when aggregating parallel edges into a single pill.
    #[must_use]
    pub const fn severity(self) -> u8 {
        match self {
            Self::Unchanged => 0,
            Self::Added => 1,
            Self::Modified => 2,
            Self::Removed => 3,
            Self::Broken => 4,
        }
    }

    /// Return the more severe of two diff statuses.
    #[must_use]
    pub const fn worst(self, other: Self) -> Self {
        if other.severity() > self.severity() {
            other
        } else {
            self
        }
    }

    /// True if this element is changed or broken in the current diff.
    #[must_use]
    pub const fn is_changed(self) -> bool {
        !matches!(self, Self::Unchanged)
    }

    /// Short symbolic marker used on cards and pills.
    #[must_use]
    pub const fn glyph(self) -> &'static str {
        match self {
            Self::Unchanged => "",
            Self::Added => "+",
            Self::Modified => "~",
            Self::Removed => "-",
            Self::Broken => "!",
        }
    }
}

/// Test reachability status for a component card.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "count", rename_all = "lowercase")]
pub enum TestStatus {
    Observed(u32),
    Static(u32),
    #[default]
    Untested,
}

/// Compatibility alias for `TestStatus`.
pub type TestCoverageStatus = TestStatus;

/// Port attachment side on a [`ComponentCard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PortSide {
    In,
    Out,
}

/// Semantic boundary kind of a [`TypedPort`] or [`BundledCallPill`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PortKind {
    Http,
    Rpc,
    Sql,
    Event,
    Call,
    Export,
}

impl PortKind {
    /// Short uppercase badge shown on pills and ports.
    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Rpc => "RPC",
            Self::Sql => "SQL",
            Self::Event => "EVT",
            Self::Call => "CALL",
            Self::Export => "EXP",
        }
    }

    /// True for cross-boundary contract kinds that transitive reduction never hides.
    #[must_use]
    pub const fn is_contract(self) -> bool {
        matches!(self, Self::Http | Self::Rpc | Self::Sql | Self::Event)
    }
}

/// Curated 12-category external I/O effect badges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EffectCategory {
    Network,
    Storage,
    Device,
    Telemetry,
    Database,
    Response,
    Queue,
    Email,
    Payments,
    Cache,
    Auth,
    Process,
}

impl EffectCategory {
    /// Compact badge label matching the TUI and visual spec.
    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Network => "NET",
            Self::Storage => "FS",
            Self::Device => "DEV",
            Self::Telemetry => "TEL",
            Self::Database => "SQL",
            Self::Response => "RES",
            Self::Queue => "EVT",
            Self::Email => "MAIL",
            Self::Payments => "PAY",
            Self::Cache => "CACHE",
            Self::Auth => "AUTH",
            Self::Process => "PROC",
        }
    }
}

/// 2D point snapped to `0.5px`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Point2D {
    pub x: f32,
    pub y: f32,
}

impl Point2D {
    /// Create a point rounded to `0.5px` increments.
    #[must_use]
    pub fn snapped(x: f32, y: f32) -> Self {
        Self {
            x: round_half(x),
            y: round_half(y),
        }
    }
}

/// Axis-aligned bounding box snapped to `0.5px`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct LayoutRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl LayoutRect {
    /// Construct a rectangle with all fields rounded to `0.5px`.
    #[must_use]
    pub fn snapped(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self {
            x: round_half(x),
            y: round_half(y),
            w: round_half(w.max(0.0)),
            h: round_half(h.max(0.0)),
        }
    }

    #[must_use]
    pub fn right(self) -> f32 {
        round_half(self.x + self.w)
    }

    #[must_use]
    pub fn bottom(self) -> f32 {
        round_half(self.y + self.h)
    }

    #[must_use]
    pub fn center_x(self) -> f32 {
        round_half(self.x + self.w * 0.5)
    }

    #[must_use]
    pub fn center_y(self) -> f32 {
        round_half(self.y + self.h * 0.5)
    }

    /// Inflate all four sides by `margin` pixels.
    #[must_use]
    pub fn inflated(self, margin: f32) -> Self {
        Self::snapped(
            self.x - margin,
            self.y - margin,
            self.w + margin * 2.0,
            self.h + margin * 2.0,
        )
    }

    /// True if the two rectangles have a strictly positive intersection area.
    #[must_use]
    pub fn intersects(self, other: Self) -> bool {
        self.x < other.right()
            && self.right() > other.x
            && self.y < other.bottom()
            && self.bottom() > other.y
    }
}

/// Typed input or output port attached to a [`ComponentCard`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TypedPort {
    pub id: String,
    pub side: PortSide,
    pub kind: PortKind,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_meta: Option<String>,
    pub line: u32,
    #[serde(default)]
    pub diff_status: DiffStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<Point2D>,
}

impl TypedPort {
    /// Create a typed port with default unchanged diff status and unset anchor.
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        side: PortSide,
        kind: PortKind,
        label: impl Into<String>,
        line: u32,
    ) -> Self {
        Self {
            id: id.into(),
            side,
            kind,
            label: label.into(),
            protocol_meta: None,
            line,
            diff_status: DiffStatus::Unchanged,
            anchor: None,
        }
    }
}

/// Individual underlying call/contract edge revealed when inspecting a [`BundledCallPill`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CallEdgeDetail {
    pub file_path: String,
    pub line: u32,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<String>,
    pub confidence: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synthesized_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered_at: Option<String>,
    #[serde(default)]
    pub observed: bool,
    #[serde(default)]
    pub diff_status: DiffStatus,
}

/// Deterministic routed curve and collision-free pill placement produced by Stage 5.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EdgeRoute {
    pub path_d: String,
    pub waypoints: Vec<Point2D>,
    pub pill_rect: LayoutRect,
    pub arrow_tip: Point2D,
    pub arrow_from: Point2D,
}

/// Parallel calls sharing `(src_card, dst_card, port_kind)` collapsed into one clickable pill.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BundledCallPill {
    pub id: String,
    pub src_card: String,
    pub dst_card: String,
    pub src_port: String,
    pub dst_port: String,
    pub port_kind: PortKind,
    pub edge_count: u32,
    pub confidence_min: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synthesized_by: Option<String>,
    #[serde(default)]
    pub observed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_summary: Option<String>,
    #[serde(default)]
    pub diff_status: DiffStatus,
    #[serde(default)]
    pub is_back_edge: bool,
    #[serde(default)]
    pub hidden_transitive: bool,
    #[serde(default)]
    pub edges: Vec<CallEdgeDetail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<EdgeRoute>,
}

impl BundledCallPill {
    /// Formatted pill badge text (e.g. `HTTP x3 !` or `RPC`).
    #[must_use]
    pub fn pill_label(&self) -> String {
        let mut s = String::from(self.port_kind.badge());
        if self.edge_count > 1 {
            s.push_str(&format!(" ×{}", self.edge_count));
        }
        let glyph = self.diff_status.glyph();
        if !glyph.is_empty() {
            s.push(' ');
            s.push_str(glyph);
        }
        if self.observed {
            s.push_str(" ✓");
        }
        s
    }

    /// ASCII-safe pill badge text used by the bitmap terminal rasterizer.
    #[must_use]
    pub fn ascii_label(&self) -> String {
        let mut s = String::from(self.port_kind.badge());
        if self.edge_count > 1 {
            s.push_str(&format!(" x{}", self.edge_count));
        }
        let glyph = self.diff_status.glyph();
        if !glyph.is_empty() {
            s.push(' ');
            s.push_str(glyph);
        }
        s
    }
}

/// Candidate target surfaced inside a [`DynamicBoundaryCap`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoundaryCandidate {
    pub symbol: String,
    pub file_path: String,
    pub line: u32,
    pub confidence: f32,
}

/// Honest dashed "Where the graph stops" end-cap for dynamic dispatch boundaries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DynamicBoundaryCap {
    pub id: String,
    pub parent_card_id: String,
    pub dispatch_form: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_key: Option<String>,
    pub file_path: String,
    pub line: u32,
    #[serde(default)]
    pub candidates: Vec<BoundaryCandidate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rect: Option<LayoutRect>,
}

/// Symbol, route, component, or table card inside a [`CompoundPackage`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComponentCard {
    pub id: String,
    pub package_id: String,
    pub title: String,
    pub kind: NodeKind,
    pub file_path: String,
    pub line_start: u32,
    pub line_end: u32,
    pub signature: String,
    #[serde(default)]
    pub ports: Vec<TypedPort>,
    #[serde(default)]
    pub effects: Vec<EffectCategory>,
    #[serde(default)]
    pub diff_status: DiffStatus,
    #[serde(default)]
    pub test_status: TestStatus,
    #[serde(default)]
    pub fan_in: u32,
    #[serde(default)]
    pub fan_out: u32,
    #[serde(default)]
    pub folded_members: u32,
    #[serde(default = "default_relevance")]
    pub relevance: f32,
    #[serde(default)]
    pub hidden_by_diff: bool,
    #[serde(default)]
    pub hidden_by_budget: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rect: Option<LayoutRect>,
}

fn default_relevance() -> f32 {
    1.0
}

impl ComponentCard {
    /// True if this card is rendered in the active viewport (not hidden by diff or budget).
    #[must_use]
    pub const fn is_active(&self) -> bool {
        !self.hidden_by_diff && !self.hidden_by_budget
    }
}

/// Monorepo package or service container holding [`ComponentCard`]s.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompoundPackage {
    pub id: String,
    pub name: String,
    pub language: String,
    #[serde(default)]
    pub layer_rank: u16,
    #[serde(default)]
    pub collapsed: bool,
    #[serde(default)]
    pub card_ids: Vec<String>,
    #[serde(default)]
    pub direct_dependents_r: u32,
    #[serde(default)]
    pub is_island: bool,
    #[serde(default)]
    pub is_generated: bool,
    #[serde(default)]
    pub diff_status: DiffStatus,
    #[serde(default)]
    pub hidden_unchanged_cards: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rect: Option<LayoutRect>,
}

/// Summary metrics computed during anti-hairball enforcement and layout.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct VizStats {
    pub total_cards_raw: usize,
    pub visible_cards: usize,
    pub folded_cards: usize,
    pub folded_packages: usize,
    pub hidden_shortcuts_count: usize,
    pub hidden_unchanged_count: usize,
    pub raw_edges: usize,
    pub bundled_pills: usize,
    pub back_edges: usize,
    pub canvas_width: f32,
    pub canvas_height: f32,
    /// Cards on a matched flow path. They stay at full opacity while `focus_card_id` is focused.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flow_card_ids: Vec<String>,
}

/// Root typed visual graph IR driving all 4 output targets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VizGraph {
    pub schema_version: u16,
    pub repo_name: String,
    pub mode: VizMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_ref: Option<String>,
    pub head_ref: String,
    pub viewport_budget: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focus_card_id: Option<String>,
    #[serde(default)]
    pub diff_only: bool,
    #[serde(default)]
    pub show_transitive_shortcuts: bool,
    #[serde(default)]
    pub packages: Vec<CompoundPackage>,
    #[serde(default)]
    pub cards: Vec<ComponentCard>,
    #[serde(default)]
    pub pills: Vec<BundledCallPill>,
    #[serde(default)]
    pub boundaries: Vec<DynamicBoundaryCap>,
    #[serde(default)]
    pub stats: VizStats,
}

impl VizGraph {
    /// Construct a new empty [`VizGraph`] with the canonical schema version and 18-card budget.
    #[must_use]
    pub fn new(
        repo_name: impl Into<String>,
        mode: VizMode,
        base_ref: Option<String>,
        head_ref: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: VIZ_SCHEMA_VERSION,
            repo_name: repo_name.into(),
            mode,
            base_ref,
            head_ref: head_ref.into(),
            viewport_budget: DEFAULT_VIEWPORT_BUDGET,
            focus_card_id: None,
            diff_only: matches!(mode, VizMode::Diff),
            show_transitive_shortcuts: false,
            packages: Vec::new(),
            cards: Vec::new(),
            pills: Vec::new(),
            boundaries: Vec::new(),
            stats: VizStats::default(),
        }
    }
}

/// Visual theme selection (`Light` Paper/Ink for docs/PRs, `Dark` Paper/Ink for terminal/IDE).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    #[default]
    Light,
    Dark,
}

/// WCAG AA verified Paper/Ink semantic color palette (`>= 4.67:1` text, `>= 3.17:1` rules).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub bg_base: &'static str,
    pub bg_elev: &'static str,
    pub bg_sel: &'static str,
    pub bg_hot: &'static str,
    pub fg_primary: &'static str,
    pub fg_secondary: &'static str,
    pub fg_muted: &'static str,
    pub fg_line_num: &'static str,
    pub ui_rule: &'static str,
    /// Fill of a component card. It differs from the canvas and package fills.
    pub card_fill: &'static str,
    /// Border of a component card: `>= 3:1` against canvas, package and card fill, also when dimmed.
    pub card_stroke: &'static str,
    pub accent_primary: &'static str,
    pub diff_added: &'static str,
    pub diff_removed: &'static str,
    pub diff_broken: &'static str,
    pub diff_modified: &'static str,
    pub port_http: &'static str,
    pub port_rpc: &'static str,
    pub port_sql: &'static str,
    pub port_event: &'static str,
    pub port_call: &'static str,
    pub port_export: &'static str,
    pub trust_observed: &'static str,
    pub trust_untested: &'static str,
}

impl Palette {
    /// Light Paper/Ink WCAG AA palette (default for standalone `.svg` exports).
    pub const LIGHT: Self = Self {
        bg_base: "#F7F6F2",
        bg_elev: "#EFECE4",
        bg_sel: "#E5E1D6",
        bg_hot: "#F5E2E5",
        fg_primary: "#16150F",
        fg_secondary: "#4A483F",
        fg_muted: "#615E54",
        fg_line_num: "#656258",
        ui_rule: "#7D796D",
        card_fill: "#FFFFFF",
        card_stroke: "#615E54",
        accent_primary: "#8A1F31",
        diff_added: "#156B3D",
        diff_removed: "#A61C24",
        diff_broken: "#9E141C",
        diff_modified: "#8A5300",
        port_http: "#135899",
        port_rpc: "#5E32A8",
        port_sql: "#8A5300",
        port_event: "#156B3D",
        port_call: "#8A1F31",
        port_export: "#0F6662",
        trust_observed: "#156B3D",
        trust_untested: "#8A5300",
    };

    /// Dark Paper/Ink WCAG AA palette (default for inline terminal previews).
    pub const DARK: Self = Self {
        bg_base: "#141310",
        bg_elev: "#1C1A15",
        bg_sel: "#27241D",
        bg_hot: "#351E22",
        fg_primary: "#F3F1EA",
        fg_secondary: "#C6C2B5",
        fg_muted: "#9A9689",
        fg_line_num: "#938F82",
        ui_rule: "#757166",
        card_fill: "#2B2820",
        card_stroke: "#9A9689",
        accent_primary: "#E899A5",
        diff_added: "#6EE7A8",
        diff_removed: "#FF8F8F",
        diff_broken: "#FF7A7A",
        diff_modified: "#F4C266",
        port_http: "#7CC4FA",
        port_rpc: "#C4A3FF",
        port_sql: "#F4C266",
        port_event: "#6EE7A8",
        port_call: "#E899A5",
        port_export: "#9EE6E2",
        trust_observed: "#6EE7A8",
        trust_untested: "#F4C266",
    };

    /// Look up the verified palette for a [`ThemeMode`].
    #[must_use]
    pub const fn for_theme(theme: ThemeMode) -> Self {
        match theme {
            ThemeMode::Light => Self::LIGHT,
            ThemeMode::Dark => Self::DARK,
        }
    }

    /// Semantic stroke/dot color for a [`PortKind`].
    #[must_use]
    pub const fn port_color(&self, kind: PortKind) -> &'static str {
        match kind {
            PortKind::Http => self.port_http,
            PortKind::Rpc => self.port_rpc,
            PortKind::Sql => self.port_sql,
            PortKind::Event => self.port_event,
            PortKind::Call => self.port_call,
            PortKind::Export => self.port_export,
        }
    }

    /// Semantic accent color for a [`DiffStatus`] (falls back to `ui_rule` when unchanged).
    #[must_use]
    pub const fn diff_color(&self, status: DiffStatus) -> &'static str {
        match status {
            DiffStatus::Unchanged => self.ui_rule,
            DiffStatus::Added => self.diff_added,
            DiffStatus::Modified => self.diff_modified,
            DiffStatus::Removed => self.diff_removed,
            DiffStatus::Broken => self.diff_broken,
        }
    }
}

/// Parse a `#RRGGBB` hex token into `(r, g, b)` bytes.
#[must_use]
pub fn parse_hex_rgb(hex: &str) -> [u8; 3] {
    let bytes = hex.trim_start_matches('#').as_bytes();
    if bytes.len() != 6 {
        return [0x80, 0x80, 0x80];
    }
    let hex_val = |b: u8| -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => 0,
        }
    };
    [
        (hex_val(bytes[0]) << 4) | hex_val(bytes[1]),
        (hex_val(bytes[2]) << 4) | hex_val(bytes[3]),
        (hex_val(bytes[4]) << 4) | hex_val(bytes[5]),
    ]
}
