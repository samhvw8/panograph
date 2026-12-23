//! 6-view synchronous `ratatui` TUI, WCAG AA Paper/Ink themes, Context-Packet Basket,
//! inline `pano-viz` preview, and zero-`tokio` `127.0.0.1:0` browser sync (`pano-tui`).
//!
//! Strictly zero `tokio`, `hyper`, or `axum` dependencies.

#![deny(clippy::all)]

pub mod render;
pub mod state;
pub mod theme;

use std::io::{self, Write};
use std::path::Path;
use std::process::Command;

use crossterm::cursor::{Hide, Show};
use crossterm::event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::{CrosstermBackend, TestBackend};
use thiserror::Error;

pub use render::{BreakpointTier, draw};
pub use state::{
    ActiveView, AgentTailEntry, AppState, BasketItem, BasketItemKind, ContextBasket, DaemonStatus,
    HygieneTab, IgnoreSummary, InclusionMode, KeymapMode, PendingAction, TuiOptions, encode_osc52,
    try_system_clipboard_copy,
};
pub use theme::{
    MAX_OSC11_TIMEOUT, ThemeRgbPalette, ThemeTokens, TuiTheme, classify_background_rgb,
    contrast_ratio, detect_terminal_theme, parse_osc11_response, relative_luminance,
    theme_from_colorfgbg,
};

/// Number of task-oriented views exposed in the TUI.
pub const TUI_VIEW_COUNT: usize = 6;

/// Errors surfaced by `pano-tui`.
#[derive(Debug, Error)]
pub enum TuiError {
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),

    #[error(transparent)]
    Query(#[from] pano_query::QueryError),

    #[error(transparent)]
    Viz(#[from] pano_viz::VizError),

    #[error(transparent)]
    Workspace(#[from] pano_workspace::WorkspaceError),
}

struct TerminalGuard {
    mouse_enabled: bool,
}

impl TerminalGuard {
    fn enter(enable_mouse: bool) -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen, Hide)?;
        if enable_mouse {
            execute!(stdout, EnableMouseCapture)?;
        }
        Ok(Self {
            mouse_enabled: enable_mouse,
        })
    }

    fn suspend(&self) -> io::Result<()> {
        restore_terminal(self.mouse_enabled)
    }

    fn resume(&self) -> io::Result<()> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen, Hide)?;
        if self.mouse_enabled {
            execute!(stdout, EnableMouseCapture)?;
        }
        Ok(())
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = restore_terminal(self.mouse_enabled);
    }
}

fn restore_terminal(mouse_enabled: bool) -> io::Result<()> {
    let mut stdout = io::stdout();
    if mouse_enabled {
        let _ = execute!(stdout, DisableMouseCapture);
    }
    let _ = execute!(stdout, LeaveAlternateScreen, Show);
    disable_raw_mode()
}

fn install_panic_hook(mouse_enabled: bool) {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = restore_terminal(mouse_enabled);
        prev(info);
    }));
}

/// Launch the interactive 6-view `ratatui` TUI against `repo_root`.
///
/// Manages raw mode, alternate screen, SGR mouse capture, panic-safe terminal restoration,
/// `$EDITOR` suspend/resume, OSC-52 clipboard output, and per-frame `BrowserSyncServer`
/// intent polling with zero `tokio` runtime.
pub fn run_tui(repo_root: &Path, opts: TuiOptions) -> Result<(), TuiError> {
    let poll_interval = opts.poll_interval;
    let enable_mouse = opts.enable_mouse;
    let mut app = AppState::open(repo_root, opts)?;

    install_panic_hook(enable_mouse);
    let guard = TerminalGuard::enter(enable_mouse)?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    while !app.should_quit {
        // Poll incoming bidirectional intents from the ephemeral `127.0.0.1:0` browser server.
        let _ = app.poll_browser_intents();

        terminal.draw(|frame| draw(frame, &app))?;

        if let Some(action) = app.pending_action.take() {
            match action {
                PendingAction::EmitOsc52(seq) => {
                    let mut out = io::stdout();
                    let _ = out.write_all(seq.as_bytes());
                    let _ = out.flush();
                }
                PendingAction::OpenEditor { file_path, line } => {
                    guard.suspend()?;
                    let _ = spawn_editor(&file_path, line);
                    guard.resume()?;
                    terminal.clear()?;
                    app.refresh_explore_results();
                    app.refresh_diff_data();
                }
            }
        }

        if event::poll(poll_interval)? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    app.handle_key(key);
                }
                Event::Mouse(mouse) => {
                    let width = terminal.size().map(|s| s.width).unwrap_or(120);
                    app.handle_mouse(mouse, width);
                }
                _ => {}
            }
        }
    }

    // Explicitly drop `BrowserSyncServer` before leaving alternate screen so SSE clients get `shutdown`.
    app.browser_sync = None;
    drop(guard);
    Ok(())
}

fn spawn_editor(file_path: &Path, line: u32) -> io::Result<()> {
    let editor = std::env::var("VISUAL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("EDITOR").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| "vi".to_string());

    let mut parts = editor.split_whitespace();
    let bin = parts.next().unwrap_or("vi");
    let mut cmd = Command::new(bin);
    for arg in parts {
        cmd.arg(arg);
    }
    cmd.arg(format!("+{}", line.max(1))).arg(file_path);
    let _ = cmd.status()?;
    Ok(())
}

/// Render `app` into a deterministic headless [`TestBackend`] and return its visible grid as
/// newline-separated UTF-8 text (useful for snapshot tests and CI verification).
#[must_use]
pub fn render_snapshot_text(app: &mut AppState, width: u16, height: u16) -> String {
    let _ = app.poll_browser_intents();
    let backend = TestBackend::new(width, height);
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(_) => return String::new(),
    };
    let _ = terminal.draw(|frame| draw(frame, app));
    let buffer = terminal.backend().buffer();

    let mut lines = Vec::with_capacity(usize::from(height));
    for y in 0..height {
        let mut row = String::with_capacity(usize::from(width));
        for x in 0..width {
            if let Some(cell) = buffer.cell((x, y)) {
                row.push_str(cell.symbol());
            }
        }
        lines.push(row.trim_end().to_string());
    }
    lines.join("\n")
}
