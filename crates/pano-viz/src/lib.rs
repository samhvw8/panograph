//! Pure-Rust Compound Sugiyama Port-Graph visual engine (`pano-viz` / `cg-viz`).
//!
//! Strictly synchronous: zero `tokio`, `hyper`, `axum`, Node.js, npm, Graphviz, or headless browser
//! dependencies. One deterministic [`VizGraph`] IR drives all 4 visual output targets:
//!
//! 1. **Inline terminal preview** ([`terminal`]): Kitty / iTerm2 PNG, Sixel, or ANSI 24-bit Unicode half-blocks.
//! 2. **Standalone `.svg`** ([`svg`]): GitHub-safe pure presentation SVG with deterministic SHA-256.
//! 3. **Offline `.html`** ([`html`]): self-contained `~42 KB` zero-network interactive viewer.
//! 4. **Ephemeral `127.0.0.1:0` browser sync** ([`serve`]): zero-`tokio` HTTP + SSE + `POST /intent`.

pub mod html;
pub mod ir;
pub mod layout;
pub mod serve;
pub mod svg;
pub mod terminal;

use thiserror::Error;

pub use html::{render_html, render_html_with_sync};
pub use ir::{
    BoundaryCandidate, BundledCallPill, CallEdgeDetail, ComponentCard, CompoundPackage,
    DEFAULT_VIEWPORT_BUDGET, DiffStatus, DynamicBoundaryCap, EdgeRoute, EffectCategory,
    LayoutRect, Palette, Point2D, PortKind, PortSide, TestCoverageStatus, TestStatus, ThemeMode,
    TypedPort, VIZ_SCHEMA_VERSION, VizGraph, VizMode, VizStats, fmt_px, parse_hex_rgb, round_half,
};
pub use layout::{
    FocusCone, compute_card_size, compute_focus_cone, enforce_anti_hairball, layout_graph,
    toggle_package,
};
pub use serve::{BrowserIntent, BrowserSyncServer, IntentOp, SyncEvent};
pub use svg::{render_laid_out_svg, render_svg, svg_sha256, xml_escape};
pub use terminal::{
    RasterBuffer, TerminalProtocol, TerminalRenderOptions, detect_terminal_protocol,
    detect_terminal_protocol_with, encode_base64, encode_iterm2_png, encode_kitty_png,
    encode_png_rgba, encode_sixel, rasterize_graph, render_graph_png, render_terminal_preview,
};

/// Errors produced by `pano-viz` rendering or live loopback serving.
#[derive(Debug, Error)]
pub enum VizError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Supported visual export formats for `pano viz`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenderTarget {
    Inline,
    Svg,
    Html,
    BrowserSync,
}
