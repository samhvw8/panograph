//! 6-view terminal UI (`pano-tui`).
//!
//! Strictly synchronous; reads `mmap` snapshots directly via `pano-query`.

/// Number of task-oriented views exposed in the TUI.
pub const TUI_VIEW_COUNT: usize = 6;
