//! WCAG 2.1 AA Paper/Ink token system and bounded OSC 11 terminal background detection.
//!
//! Strictly synchronous (`<=50 ms` OSC 11 probe timeout with `DarkPaper` fallback).

use std::io::{IsTerminal, Read, Write};
use std::time::{Duration, Instant};

use pano_viz::ThemeMode;
use ratatui::style::{Color, Modifier, Style};
use serde::{Deserialize, Serialize};

/// Hard upper bound for terminal OSC 11 background probing (`50 ms`).
pub const MAX_OSC11_TIMEOUT: Duration = Duration::from_millis(50);

/// Active TUI Paper/Ink color theme.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TuiTheme {
    #[default]
    DarkPaper,
    LightPaper,
}

impl TuiTheme {
    /// Toggle between `DarkPaper` and `LightPaper`.
    #[must_use]
    pub const fn toggle(self) -> Self {
        match self {
            Self::DarkPaper => Self::LightPaper,
            Self::LightPaper => Self::DarkPaper,
        }
    }

    /// Short human-readable badge label shown in the top bar.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::DarkPaper => "DarkPaper",
            Self::LightPaper => "LightPaper",
        }
    }

    /// Map into the matching `pano-viz` theme mode.
    #[must_use]
    pub const fn to_viz_theme(self) -> ThemeMode {
        match self {
            Self::DarkPaper => ThemeMode::Dark,
            Self::LightPaper => ThemeMode::Light,
        }
    }

    /// Materialize the exact WCAG 2.1 AA RGB token palette for this theme.
    #[must_use]
    pub const fn tokens(self, no_color: bool) -> ThemeTokens {
        if no_color {
            return ThemeTokens::no_color();
        }
        match self {
            Self::DarkPaper => ThemeTokens::dark_paper(),
            Self::LightPaper => ThemeTokens::light_paper(),
        }
    }

    /// Raw RGB values for WCAG 2.1 contrast auditing.
    #[must_use]
    pub const fn rgb_palette(self) -> ThemeRgbPalette {
        match self {
            Self::DarkPaper => ThemeRgbPalette::DARK_PAPER,
            Self::LightPaper => ThemeRgbPalette::LIGHT_PAPER,
        }
    }
}

/// Raw 8-bit sRGB channels for every Paper/Ink semantic token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemeRgbPalette {
    pub bg_base: (u8, u8, u8),
    pub bg_elev: (u8, u8, u8),
    pub bg_sel: (u8, u8, u8),
    pub bg_hot: (u8, u8, u8),
    pub fg_primary: (u8, u8, u8),
    pub fg_secondary: (u8, u8, u8),
    pub fg_muted: (u8, u8, u8),
    pub fg_line_num: (u8, u8, u8),
    pub ui_rule: (u8, u8, u8),
    pub accent_teal: (u8, u8, u8),
    pub accent_primary: (u8, u8, u8),
    pub diff_added: (u8, u8, u8),
    pub diff_removed: (u8, u8, u8),
    pub diff_broken: (u8, u8, u8),
    pub diff_modified: (u8, u8, u8),
    pub port_http: (u8, u8, u8),
    pub port_rpc: (u8, u8, u8),
    pub port_export: (u8, u8, u8),
}

impl ThemeRgbPalette {
    /// Dark Paper/Ink palette (`#141311` canvas, `#2DD4BF` teal accent, WCAG AA verified).
    pub const DARK_PAPER: Self = Self {
        bg_base: (0x14, 0x13, 0x11),
        bg_elev: (0x1C, 0x1A, 0x16),
        bg_sel: (0x27, 0x24, 0x1D),
        bg_hot: (0x35, 0x1E, 0x22),
        fg_primary: (0xF3, 0xF1, 0xEA),
        fg_secondary: (0xC6, 0xC2, 0xB5),
        fg_muted: (0x9A, 0x96, 0x89),
        fg_line_num: (0x93, 0x8F, 0x82),
        ui_rule: (0x75, 0x71, 0x66),
        accent_teal: (0x2D, 0xD4, 0xBF),
        accent_primary: (0xE8, 0x99, 0xA5),
        diff_added: (0x6E, 0xE7, 0xA8),
        diff_removed: (0xFF, 0x8F, 0x8F),
        diff_broken: (0xFF, 0x7A, 0x7A),
        diff_modified: (0xF4, 0xC2, 0x66),
        port_http: (0x7C, 0xC4, 0xFA),
        port_rpc: (0xC4, 0xA3, 0xFF),
        port_export: (0x9E, 0xE6, 0xE2),
    };

    /// Light Paper/Ink palette (`#FAF9F6` canvas, `#0D7377` teal accent, WCAG AA verified).
    pub const LIGHT_PAPER: Self = Self {
        bg_base: (0xFA, 0xF9, 0xF6),
        bg_elev: (0xF2, 0xEF, 0xE7),
        bg_sel: (0xEE, 0xEB, 0xE2),
        bg_hot: (0xF5, 0xE2, 0xE5),
        fg_primary: (0x16, 0x15, 0x0F),
        fg_secondary: (0x4A, 0x48, 0x3F),
        fg_muted: (0x5E, 0x5B, 0x51),
        fg_line_num: (0x61, 0x5E, 0x54),
        ui_rule: (0x76, 0x72, 0x66),
        accent_teal: (0x0D, 0x73, 0x77),
        accent_primary: (0x8A, 0x1F, 0x31),
        diff_added: (0x15, 0x6B, 0x3D),
        diff_removed: (0xA6, 0x1C, 0x24),
        diff_broken: (0x9E, 0x14, 0x1C),
        diff_modified: (0x8A, 0x53, 0x00),
        port_http: (0x13, 0x58, 0x99),
        port_rpc: (0x5E, 0x32, 0xA8),
        port_export: (0x0F, 0x66, 0x62),
    };
}

/// Resolved `ratatui` color tokens ready for widget styling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemeTokens {
    pub bg_base: Color,
    pub bg_elev: Color,
    pub bg_sel: Color,
    pub bg_hot: Color,
    pub fg_primary: Color,
    pub fg_secondary: Color,
    pub fg_muted: Color,
    pub fg_line_num: Color,
    pub ui_rule: Color,
    pub accent_teal: Color,
    pub accent_primary: Color,
    pub diff_added: Color,
    pub diff_removed: Color,
    pub diff_broken: Color,
    pub diff_modified: Color,
    pub port_http: Color,
    pub port_rpc: Color,
    pub port_export: Color,
}

const fn rgb(c: (u8, u8, u8)) -> Color {
    Color::Rgb(c.0, c.1, c.2)
}

impl ThemeTokens {
    #[must_use]
    pub const fn from_rgb(p: ThemeRgbPalette) -> Self {
        Self {
            bg_base: rgb(p.bg_base),
            bg_elev: rgb(p.bg_elev),
            bg_sel: rgb(p.bg_sel),
            bg_hot: rgb(p.bg_hot),
            fg_primary: rgb(p.fg_primary),
            fg_secondary: rgb(p.fg_secondary),
            fg_muted: rgb(p.fg_muted),
            fg_line_num: rgb(p.fg_line_num),
            ui_rule: rgb(p.ui_rule),
            accent_teal: rgb(p.accent_teal),
            accent_primary: rgb(p.accent_primary),
            diff_added: rgb(p.diff_added),
            diff_removed: rgb(p.diff_removed),
            diff_broken: rgb(p.diff_broken),
            diff_modified: rgb(p.diff_modified),
            port_http: rgb(p.port_http),
            port_rpc: rgb(p.port_rpc),
            port_export: rgb(p.port_export),
        }
    }

    #[must_use]
    pub const fn dark_paper() -> Self {
        Self::from_rgb(ThemeRgbPalette::DARK_PAPER)
    }

    #[must_use]
    pub const fn light_paper() -> Self {
        Self::from_rgb(ThemeRgbPalette::LIGHT_PAPER)
    }

    /// `NO_COLOR=1` safe token set relying strictly on terminal defaults and modifiers.
    #[must_use]
    pub const fn no_color() -> Self {
        Self {
            bg_base: Color::Reset,
            bg_elev: Color::Reset,
            bg_sel: Color::Reset,
            bg_hot: Color::Reset,
            fg_primary: Color::Reset,
            fg_secondary: Color::Reset,
            fg_muted: Color::Reset,
            fg_line_num: Color::Reset,
            ui_rule: Color::Reset,
            accent_teal: Color::Reset,
            accent_primary: Color::Reset,
            diff_added: Color::Reset,
            diff_removed: Color::Reset,
            diff_broken: Color::Reset,
            diff_modified: Color::Reset,
            port_http: Color::Reset,
            port_rpc: Color::Reset,
            port_export: Color::Reset,
        }
    }

    #[must_use]
    pub fn base_style(self) -> Style {
        Style::default().fg(self.fg_primary).bg(self.bg_base)
    }

    #[must_use]
    pub fn header_style(self) -> Style {
        Style::default()
            .fg(self.fg_primary)
            .bg(self.bg_elev)
            .add_modifier(Modifier::BOLD)
    }

    #[must_use]
    pub fn status_style(self) -> Style {
        Style::default().fg(self.fg_secondary).bg(self.bg_elev)
    }

    #[must_use]
    pub fn border_style(self, focused: bool) -> Style {
        if focused {
            Style::default()
                .fg(self.accent_teal)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(self.ui_rule)
        }
    }

    #[must_use]
    pub fn selected_row_style(self) -> Style {
        Style::default()
            .fg(self.fg_primary)
            .bg(self.bg_sel)
            .add_modifier(Modifier::BOLD)
    }

    #[must_use]
    pub fn hot_band_style(self) -> Style {
        Style::default()
            .fg(self.diff_broken)
            .bg(self.bg_hot)
            .add_modifier(Modifier::BOLD)
    }

    #[must_use]
    pub fn accent_style(self) -> Style {
        Style::default()
            .fg(self.accent_teal)
            .add_modifier(Modifier::BOLD)
    }

    #[must_use]
    pub fn muted_style(self) -> Style {
        Style::default().fg(self.fg_muted)
    }
}

/// Compute WCAG 2.1 relative luminance (`0.0` = black, `1.0` = white).
#[must_use]
pub fn relative_luminance(rgb: (u8, u8, u8)) -> f64 {
    fn channel(v: u8) -> f64 {
        let s = f64::from(v) / 255.0;
        if s <= 0.03928 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    }
    0.2126 * channel(rgb.0) + 0.7152 * channel(rgb.1) + 0.0722 * channel(rgb.2)
}

/// Compute WCAG 2.1 contrast ratio (`1.0 ..= 21.0`) between two sRGB colors.
#[must_use]
pub fn contrast_ratio(a: (u8, u8, u8), b: (u8, u8, u8)) -> f64 {
    let la = relative_luminance(a);
    let lb = relative_luminance(b);
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

/// Classify a terminal background RGB color into `LightPaper` or `DarkPaper`.
#[must_use]
pub fn classify_background_rgb(rgb: (u8, u8, u8)) -> TuiTheme {
    if relative_luminance(rgb) >= 0.40 {
        TuiTheme::LightPaper
    } else {
        TuiTheme::DarkPaper
    }
}

/// Parse an OSC 11 terminal background reply such as `\x1b]11;rgb:ffff/fafa/f6f6\x07`
/// or `\x1b]11;rgb:14/13/11\x1b\\`.
#[must_use]
pub fn parse_osc11_response(raw: &str) -> Option<(u8, u8, u8)> {
    let idx = raw.find("rgb:")?;
    let rest = &raw[idx + 4..];
    let end = rest
        .find(|c: char| c == '\x07' || c == '\x1b' || c.is_whitespace())
        .unwrap_or(rest.len());
    let body = &rest[..end];
    let mut parts = body.split('/');
    let r = parse_osc_channel(parts.next()?)?;
    let g = parse_osc_channel(parts.next()?)?;
    let b = parse_osc_channel(parts.next()?)?;
    Some((r, g, b))
}

fn parse_osc_channel(hex: &str) -> Option<u8> {
    if hex.is_empty() || hex.len() > 4 {
        return None;
    }
    let val = u16::from_str_radix(hex, 16).ok()?;
    let scaled = match hex.len() {
        1 => (val * 17) as u8,
        2 => val as u8,
        3 => ((u32::from(val) * 255) / 0x0FFF) as u8,
        4 => (val >> 8) as u8,
        _ => return None,
    };
    Some(scaled)
}

/// Fallback heuristic inspecting `COLORFGBG` (e.g. `0;15` -> light, `15;0` -> dark).
#[must_use]
pub fn theme_from_colorfgbg(val: &str) -> Option<TuiTheme> {
    let bg_str = val.rsplit(';').next()?.trim();
    let bg: u8 = bg_str.parse().ok()?;
    if matches!(bg, 7 | 15) {
        Some(TuiTheme::LightPaper)
    } else {
        Some(TuiTheme::DarkPaper)
    }
}

/// Probe the terminal background via OSC 11 with a strict `<=50 ms` timeout.
///
/// Falls back to `COLORFGBG` and then [`TuiTheme::DarkPaper`] when stdin/stdout is not a TTY
/// or the terminal does not answer within the bounded deadline.
#[must_use]
pub fn detect_terminal_theme(timeout: Duration) -> TuiTheme {
    let bounded = timeout.min(MAX_OSC11_TIMEOUT);
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return std::env::var("COLORFGBG")
            .ok()
            .and_then(|v| theme_from_colorfgbg(&v))
            .unwrap_or(TuiTheme::DarkPaper);
    }

    if let Some(rgb) = probe_osc11_tty(bounded) {
        return classify_background_rgb(rgb);
    }

    std::env::var("COLORFGBG")
        .ok()
        .and_then(|v| theme_from_colorfgbg(&v))
        .unwrap_or(TuiTheme::DarkPaper)
}

fn probe_osc11_tty(timeout: Duration) -> Option<(u8, u8, u8)> {
    if timeout.is_zero() {
        return None;
    }
    if crossterm::terminal::enable_raw_mode().is_err() {
        return None;
    }

    let result = (|| {
        let mut out = std::io::stdout();
        if out.write_all(b"\x1b]11;?\x07").is_err() || out.flush().is_err() {
            return None;
        }

        let deadline = Instant::now() + timeout;
        let mut buf = Vec::with_capacity(64);
        let mut stdin = std::io::stdin();

        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let slice = remaining.min(Duration::from_millis(5));
            if crossterm::event::poll(slice).ok() != Some(true) {
                continue;
            }
            let mut byte = [0u8; 1];
            match stdin.read(&mut byte) {
                Ok(1) => {
                    buf.push(byte[0]);
                    if byte[0] == 0x07 || buf.ends_with(b"\x1b\\") || buf.len() >= 64 {
                        break;
                    }
                }
                _ => break,
            }
        }

        let raw = String::from_utf8_lossy(&buf);
        parse_osc11_response(&raw)
    })();

    let _ = crossterm::terminal::disable_raw_mode();
    result
}
