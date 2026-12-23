//! Pure-Rust visual graph renderer (`pano-viz`).
//!
//! Strictly synchronous; zero Node.js and zero async runtime dependencies.

/// Supported visual export formats for `pano viz`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenderTarget {
    Inline,
    Svg,
    Html,
    BrowserSync,
}
