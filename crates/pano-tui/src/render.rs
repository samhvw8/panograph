//! Responsive 6-view `ratatui` renderer (`pano-tui::render`).
//!
//! 3-tier responsive breakpoints:
//! - `>= 140` cols: Full 3-pane layout.
//! - `100..=139` cols: `42% | 58%` 2-pane split (`Tab` cycles to 3rd pane, `z` zooms `100%`).
//! - `< 100` cols: Single-pane focus with `[List] [Detail] [Source]` breadcrumb sub-tabs.

use pano_query::{BreakSeverity, ContractStatus, ExclusionBucket};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Wrap};

use crate::state::{ActiveView, AppState, HygieneTab};
use crate::theme::ThemeTokens;

/// Responsive layout tier computed from terminal width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakpointTier {
    /// `width >= 140` — full 3-pane layout.
    Wide,
    /// `100 <= width < 140` — 2-pane split with collapsible 3rd drawer.
    Medium,
    /// `width < 100` — single-pane focus with breadcrumb sub-tabs.
    Compact,
}

impl BreakpointTier {
    #[must_use]
    pub const fn from_width(width: u16) -> Self {
        if width >= 140 {
            Self::Wide
        } else if width >= 100 {
            Self::Medium
        } else {
            Self::Compact
        }
    }
}

/// Render the entire 6-view TUI frame cleanly onto `frame`.
pub fn draw(frame: &mut Frame<'_>, app: &AppState) {
    let area = frame.area();
    if area.width < 10 || area.height < 5 {
        return;
    }

    let tokens = app.theme.tokens(app.no_color);
    frame.render_widget(Block::default().style(tokens.base_style()), area);

    let footer_height = if area.height >= 12 { 2 } else { 1 };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(3),
            Constraint::Length(footer_height),
        ])
        .split(area);

    render_header_bar(frame, chunks[0], app, tokens);
    render_tab_strip(frame, chunks[1], app, tokens);
    render_active_view(frame, chunks[2], app, tokens);
    render_footer(frame, chunks[3], app, tokens);

    if app.preview_visible {
        render_preview_overlay(frame, area, app, tokens);
    }
    if app.help_visible {
        render_help_overlay(frame, area, tokens);
    }
}

fn render_header_bar(frame: &mut Frame<'_>, area: Rect, app: &AppState, tokens: ThemeTokens) {
    let (syms, edges) = app.header_counts();
    let query_ms = (app.last_query_us as f64) / 1000.0;
    let mut spans = vec![
        Span::styled(
            " PANO ",
            Style::default()
                .fg(tokens.bg_base)
                .bg(tokens.accent_teal)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" {} ", app.repo_name),
            Style::default()
                .fg(tokens.fg_primary)
                .bg(tokens.bg_elev)
                .add_modifier(Modifier::BOLD),
        ),
    ];

    if let Some(wt) = &app.worktree_label {
        spans.push(Span::styled(
            format!("(wt:{wt}) "),
            Style::default().fg(tokens.accent_teal).bg(tokens.bg_elev),
        ));
    }

    if app.diff_mode || !app.diff_symbols.is_empty() {
        let diff_color = if app.diff_broken_callers.is_empty() {
            tokens.diff_modified
        } else {
            tokens.diff_broken
        };
        spans.push(Span::styled(
            format!(
                "[Δ main..HEAD: {} sym · {} brk] ",
                app.diff_symbols.len(),
                app.diff_broken_callers.len()
            ),
            Style::default()
                .fg(diff_color)
                .bg(tokens.bg_elev)
                .add_modifier(Modifier::BOLD),
        ));
    }

    spans.push(Span::styled(
        format!("{syms} sym · {edges} edges "),
        Style::default().fg(tokens.fg_secondary).bg(tokens.bg_elev),
    ));

    if app.engine.is_read_only() {
        spans.push(Span::styled(
            "[RO] ",
            Style::default().fg(tokens.diff_modified).bg(tokens.bg_elev),
        ));
    }

    spans.push(Span::styled(
        format!("· {query_ms:.1}ms · {} ", app.theme.label()),
        Style::default().fg(tokens.fg_muted).bg(tokens.bg_elev),
    ));

    if let Some(ref server) = app.browser_sync {
        spans.push(Span::styled(
            format!("[web:{}]", server.port()),
            Style::default()
                .fg(tokens.diff_added)
                .bg(tokens.bg_elev)
                .add_modifier(Modifier::BOLD),
        ));
    }

    let line = Line::from(spans);
    frame.render_widget(Paragraph::new(line).style(tokens.header_style()), area);
}

fn render_tab_strip(frame: &mut Frame<'_>, area: Rect, app: &AppState, tokens: ThemeTokens) {
    let mut spans = Vec::new();
    for view in ActiveView::ALL {
        let active = app.active_view == view;
        let badge = match view {
            ActiveView::DiffSubtraction if !app.diff_symbols.is_empty() => {
                format!("({})", app.diff_symbols.len())
            }
            ActiveView::Contracts if app.contracts_report.drift_count > 0 => {
                format!("({}!)", app.contracts_report.drift_count)
            }
            ActiveView::Hygiene => {
                let total =
                    app.dead_code.dead_symbols.len() + app.unreachable_files.orphans.len();
                format!("({total})")
            }
            _ => String::new(),
        };

        let label = if active {
            format!(" [{} {}{}] ", view.number(), view.tab_label(), badge)
        } else {
            format!(" {} {}{} ", view.number(), view.tab_label(), badge)
        };

        let style = if active {
            Style::default()
                .fg(tokens.accent_teal)
                .bg(tokens.bg_sel)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(tokens.fg_secondary).bg(tokens.bg_elev)
        };
        spans.push(Span::styled(label, style));
    }

    spans.push(Span::styled(
        format!(
            "  [Basket: {} · ~{} tok]",
            app.basket.len(),
            app.basket.total_tokens_estimate()
        ),
        Style::default()
            .fg(if app.basket.is_empty() {
                tokens.fg_muted
            } else {
                tokens.accent_primary
            })
            .bg(tokens.bg_elev)
            .add_modifier(Modifier::BOLD),
    ));

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(tokens.status_style()),
        area,
    );
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, app: &AppState, tokens: ThemeTokens) {
    let mode_tag = if app.search_mode { "SEARCH" } else { "NORMAL" };
    let loc = app
        .selected_location()
        .map(|(f, l)| format!("{f}:{l}"))
        .unwrap_or_else(|| "-".to_string());

    let extra = app
        .status_toast
        .as_deref()
        .map(|t| format!(" · {t}"))
        .unwrap_or_default();

    let status_line = Line::from(vec![
        Span::styled(
            format!(" {mode_tag} "),
            Style::default()
                .fg(tokens.bg_base)
                .bg(if app.search_mode {
                    tokens.diff_modified
                } else {
                    tokens.accent_teal
                })
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" {} ", app.daemon_status.as_str()),
            Style::default()
                .fg(match app.daemon_status {
                    crate::state::DaemonStatus::Off => tokens.fg_secondary,
                    crate::state::DaemonStatus::Warm => tokens.diff_added,
                })
                .bg(tokens.bg_elev)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("│ {} │ {}{} ", app.active_view.full_title(), loc, extra),
            Style::default().fg(tokens.fg_secondary).bg(tokens.bg_elev),
        ),
    ]);

    if area.height == 1 {
        frame.render_widget(Paragraph::new(status_line).style(tokens.status_style()), area);
        return;
    }

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(1)])
        .split(area);

    let view_hint = match app.active_view {
        ActiveView::ExploreMap => "f pkg  / search",
        ActiveView::FlowBlast => "s simulate  Space stage",
        ActiveView::DiffSubtraction => "d toggle diff  Space stage",
        ActiveView::Contracts => "f drift-only  Space stage",
        ActiveView::Hygiene => "o dead/orphan  s sim-prune",
        ActiveView::AgentBasket => "m mode(Body|Sig|Tree)  y copy  p export  C clear",
    };

    let hint_line = Line::from(vec![
        Span::styled(
            " 1-6 views  j/k nav  Tab pane  ",
            Style::default().fg(tokens.fg_muted).bg(tokens.bg_base),
        ),
        Span::styled(
            format!("{view_hint}  "),
            Style::default().fg(tokens.accent_teal).bg(tokens.bg_base),
        ),
        Span::styled(
            "Space basket  y @1=  p file  e $EDITOR  v viz  g web  t theme  ? help  q quit",
            Style::default().fg(tokens.fg_muted).bg(tokens.bg_base),
        ),
    ]);

    frame.render_widget(Paragraph::new(hint_line).style(tokens.base_style()), rows[0]);
    frame.render_widget(Paragraph::new(status_line).style(tokens.status_style()), rows[1]);
}

/// Split a view body according to responsive 3-tier breakpoints and `zoomed` state.
/// Returns up to 3 pane rectangles `(pane0, pane1, pane2)`.
fn split_three_panes(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &AppState,
    tokens: ThemeTokens,
    wide_ratios: [u16; 3],
    subtab_labels: [&str; 3],
) -> [Option<Rect>; 3] {
    if app.zoomed {
        let idx = (app.focused_pane as usize).min(2);
        let mut out = [None, None, None];
        out[idx] = Some(area);
        return out;
    }

    match BreakpointTier::from_width(area.width) {
        BreakpointTier::Wide => {
            let cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([
                    Constraint::Percentage(wide_ratios[0]),
                    Constraint::Percentage(wide_ratios[1]),
                    Constraint::Percentage(wide_ratios[2]),
                ])
                .split(area);
            [Some(cols[0]), Some(cols[1]), Some(cols[2])]
        }
        BreakpointTier::Medium => {
            let cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
                .split(area);
            if app.focused_pane == 2 {
                [Some(cols[0]), None, Some(cols[1])]
            } else {
                [Some(cols[0]), Some(cols[1]), None]
            }
        }
        BreakpointTier::Compact => {
            let rows = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(1), Constraint::Min(2)])
                .split(area);
            let active = (app.focused_pane as usize).min(2);
            let mut spans = Vec::new();
            for (idx, label) in subtab_labels.iter().enumerate() {
                let text = if idx == active {
                    format!(" [{label}] ")
                } else {
                    format!("  {label}  ")
                };
                let style = if idx == active {
                    Style::default()
                        .fg(tokens.accent_teal)
                        .bg(tokens.bg_sel)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(tokens.fg_muted).bg(tokens.bg_elev)
                };
                spans.push(Span::styled(text, style));
            }
            frame.render_widget(Paragraph::new(Line::from(spans)), rows[0]);
            let mut out = [None, None, None];
            out[active] = Some(rows[1]);
            out
        }
    }
}

fn render_active_view(frame: &mut Frame<'_>, area: Rect, app: &AppState, tokens: ThemeTokens) {
    match app.active_view {
        ActiveView::ExploreMap => render_view_explore(frame, area, app, tokens),
        ActiveView::FlowBlast => render_view_flow_blast(frame, area, app, tokens),
        ActiveView::DiffSubtraction => render_view_diff(frame, area, app, tokens),
        ActiveView::Contracts => render_view_contracts(frame, area, app, tokens),
        ActiveView::Hygiene => render_view_hygiene(frame, area, app, tokens),
        ActiveView::AgentBasket => render_view_agent_basket(frame, area, app, tokens),
    }
}

// ============================================================================
// View 1 — Explore / Map
// ============================================================================

fn render_view_explore(frame: &mut Frame<'_>, area: Rect, app: &AppState, tokens: ThemeTokens) {
    let panes = split_three_panes(
        frame,
        area,
        app,
        tokens,
        [28, 34, 38],
        ["List", "Detail", "Source"],
    );

    if let Some(p0) = panes[0] {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Min(2)])
            .split(p0);

        let search_title = if app.search_mode {
            " Search (typing... Esc/Enter done) "
        } else {
            " Search & Packages (`/`, `f` pkg) "
        };
        let pkg_pill = app
            .package_filter
            .and_then(|i| app.map_result.packages.get(i))
            .map(|p| format!("pkg:{}", p.name))
            .unwrap_or_else(|| "pkg:all".to_string());
        let search_text = format!(
            "> {}{}  [{}]",
            app.search_query,
            if app.search_mode { "█" } else { "" },
            pkg_pill
        );
        let search_box = Paragraph::new(search_text)
            .style(tokens.base_style())
            .block(
                Block::default()
                    .title(search_title)
                    .borders(Borders::ALL)
                    .border_style(tokens.border_style(app.search_mode || app.focused_pane == 0)),
            );
        frame.render_widget(search_box, chunks[0]);

        let mut items: Vec<ListItem<'_>> = Vec::new();
        for (idx, m) in app.explore_matches.iter().enumerate() {
            let staged = app.basket.contains_key(&format!("sym:{}", m.detail.nid.raw()));
            let mark = if staged { "[*]" } else { "   " };
            let prefix = if idx == app.explore_selected_idx {
                "▶"
            } else {
                " "
            };
            let line = Line::from(vec![
                Span::styled(
                    format!("{prefix}{mark} "),
                    Style::default().fg(if staged {
                        tokens.accent_primary
                    } else {
                        tokens.fg_muted
                    }),
                ),
                Span::styled(
                    format!("{} ", short_kind_glyph(m.detail.kind)),
                    Style::default().fg(tokens.accent_teal),
                ),
                Span::styled(
                    m.detail.name.clone(),
                    if idx == app.explore_selected_idx {
                        tokens.selected_row_style()
                    } else {
                        Style::default().fg(tokens.fg_primary)
                    },
                ),
                Span::styled(
                    format!("  :{}", m.detail.start_line),
                    Style::default().fg(tokens.fg_muted),
                ),
            ]);
            items.push(ListItem::new(line));
        }
        if items.is_empty() {
            items.push(ListItem::new(Span::styled(
                "No matching symbols (try `/` to search)",
                tokens.muted_style(),
            )));
        }

        let list = List::new(items).block(
            Block::default()
                .title(format!(
                    " Explore / Map ({} sym · {} pkgs) ",
                    app.explore_matches.len(),
                    app.map_result.packages.len()
                ))
                .borders(Borders::ALL)
                .border_style(tokens.border_style(app.focused_pane == 0)),
        );
        frame.render_widget(list, chunks[1]);
    }

    if let Some(p1) = panes[1] {
        let mut lines: Vec<Line<'_>> = Vec::new();
        if let Some(sym) = app.focused_symbol() {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{} {} ", short_kind_glyph(sym.kind), sym.qualified_name),
                    tokens.accent_style(),
                ),
                Span::styled(format!("[{}]", sym.pkg_name), tokens.muted_style()),
            ]));
            lines.push(Line::from(Span::styled(
                format!(
                    "{}:{}-{}",
                    sym.file_path, sym.start_line, sym.end_line
                ),
                Style::default().fg(tokens.fg_secondary),
            )));
            if let Some(sig) = &sym.signature {
                lines.push(Line::from(Span::styled(
                    sig.clone(),
                    Style::default().fg(tokens.fg_primary),
                )));
            }
            lines.push(Line::from(Span::styled(
                format!("── Callers (← {}) ──", app.selected_callers.len()),
                Style::default().fg(tokens.accent_primary),
            )));
            if app.selected_callers.is_empty() {
                lines.push(Line::from(Span::styled("  (none)", tokens.muted_style())));
            } else {
                for c in app.selected_callers.iter().take(8) {
                    lines.push(Line::from(vec![
                        Span::styled("  ● ", Style::default().fg(tokens.port_http)),
                        Span::styled(c.name.clone(), Style::default().fg(tokens.fg_primary)),
                        Span::styled(
                            format!("  {}:{}", c.file_path, c.start_line),
                            tokens.muted_style(),
                        ),
                    ]));
                }
            }

            lines.push(Line::from(Span::styled(
                format!("── Callees (→ {}) ──", app.selected_callees.len()),
                Style::default().fg(tokens.accent_teal),
            )));
            if app.selected_callees.is_empty() {
                lines.push(Line::from(Span::styled("  (none)", tokens.muted_style())));
            } else {
                for c in app.selected_callees.iter().take(8) {
                    lines.push(Line::from(vec![
                        Span::styled("  ◆ ", Style::default().fg(tokens.diff_added)),
                        Span::styled(c.name.clone(), Style::default().fg(tokens.fg_primary)),
                        Span::styled(
                            format!("  {}:{}", c.file_path, c.start_line),
                            tokens.muted_style(),
                        ),
                    ]));
                }
            }

            if let Some(hier) = &app.selected_hierarchy {
                if !hier.ancestors.is_empty() || !hier.subtypes.is_empty() {
                    lines.push(Line::from(Span::styled(
                        format!(
                            "── Type Hierarchy ({} impls) ──",
                            hier.implementation_count
                        ),
                        Style::default().fg(tokens.port_rpc),
                    )));
                    for rel in hier.ancestors.iter().chain(&hier.subtypes).take(5) {
                        lines.push(Line::from(Span::styled(
                            format!("  {} ({}:{})", rel.name, rel.file_path, rel.start_line),
                            Style::default().fg(tokens.fg_secondary),
                        )));
                    }
                }
            }
        } else {
            lines.push(Line::from(Span::styled(
                "Select a symbol to inspect callers, callees, and type hierarchy.",
                tokens.muted_style(),
            )));
        }

        let para = Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .title(" Graph Neighbors & Map ")
                    .borders(Borders::ALL)
                    .border_style(tokens.border_style(app.focused_pane == 1)),
            );
        frame.render_widget(para, p1);
    }

    if let Some(p2) = panes[2] {
        let title = app
            .focused_symbol()
            .map(|s| format!(" Source: {}:{} ", s.file_path, s.start_line))
            .unwrap_or_else(|| " Source Preview ".to_string());
        let highlight_line = app.focused_symbol().map(|s| s.start_line);
        let lines = render_syntax_lines(&app.selected_source_lines, highlight_line, tokens);
        let para = Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .title(title)
                    .borders(Borders::ALL)
                    .border_style(tokens.border_style(app.focused_pane == 2)),
            );
        frame.render_widget(para, p2);
    }
}

// ============================================================================
// View 2 — Flow & Blast (+ <10ms Pre-Edit Simulate)
// ============================================================================

fn render_view_flow_blast(frame: &mut Frame<'_>, area: Rect, app: &AppState, tokens: ThemeTokens) {
    let panes = split_three_panes(
        frame,
        area,
        app,
        tokens,
        [26, 44, 30],
        ["Scenarios", "Guarded Flow", "Blast & Simulate"],
    );

    if let Some(p0) = panes[0] {
        let mut items: Vec<ListItem<'_>> = Vec::new();
        for (idx, path) in app.flow_result.paths.iter().enumerate() {
            let prefix = if idx == app.flow_selected_idx { "▶ " } else { "  " };
            let from = path.hops.first().map(|h| h.from_name.as_str()).unwrap_or("?");
            let to = path.hops.last().map(|h| h.to_name.as_str()).unwrap_or("?");
            let obs = if path.has_observed { " [OBS]" } else { "" };
            let text = format!("{prefix}{from} → {to} ({} hops){obs}", path.hops.len());
            items.push(ListItem::new(Span::styled(
                text,
                if idx == app.flow_selected_idx {
                    tokens.selected_row_style()
                } else {
                    Style::default().fg(tokens.fg_primary)
                },
            )));
        }
        if items.is_empty() {
            items.push(ListItem::new(Span::styled(
                "No multi-hop flows for current selection",
                tokens.muted_style(),
            )));
        }
        let list = List::new(items).block(
            Block::default()
                .title(format!(" Flow Scenarios ({}) ", app.flow_result.paths.len()))
                .borders(Borders::ALL)
                .border_style(tokens.border_style(app.focused_pane == 0)),
        );
        frame.render_widget(list, p0);
    }

    if let Some(p1) = panes[1] {
        let mut lines: Vec<Line<'_>> = Vec::new();
        if let Some(path) = app.flow_result.paths.get(app.flow_selected_idx) {
            for (i, hop) in path.hops.iter().enumerate() {
                let obs = if hop.observed { " [OBS]" } else { "" };
                let xtier = if hop.cross_tier { " [X-TIER]" } else { "" };
                lines.push(Line::from(vec![
                    Span::styled(format!("● [{}] ", i + 1), tokens.accent_style()),
                    Span::styled(
                        format!("{} → {}", hop.from_name, hop.to_name),
                        Style::default().fg(tokens.fg_primary).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{obs}{xtier}"),
                        Style::default().fg(tokens.diff_added),
                    ),
                ]));
                lines.push(Line::from(Span::styled(
                    format!("   {}:{} -> {}:{}", hop.from_file, hop.callsite_line, hop.to_file, hop.to_line),
                    tokens.muted_style(),
                )));
                if let Some(via) = &hop.via {
                    lines.push(Line::from(Span::styled(
                        format!("   │ via {via}"),
                        Style::default().fg(tokens.port_http),
                    )));
                }
                if let Some(guard) = &hop.when_guard {
                    lines.push(Line::from(Span::styled(
                        format!("   │ WHEN {guard}"),
                        Style::default().fg(tokens.diff_modified),
                    )));
                }
            }
        } else {
            lines.push(Line::from(Span::styled(
                "Guarded Execution Flow (`via`/`WHEN` guards surface here).",
                tokens.muted_style(),
            )));
        }

        if !app.flow_result.dynamic_boundaries.is_empty() {
            lines.push(Line::from(Span::styled(
                "── Where the graph stops (dynamic) ──",
                Style::default().fg(tokens.diff_modified),
            )));
            for b in &app.flow_result.dynamic_boundaries {
                lines.push(Line::from(Span::styled(
                    format!(" ┊ {} ({}:{}) — {}", b.at_symbol, b.file_path, b.line, b.reason),
                    Style::default().fg(tokens.fg_secondary),
                )));
            }
        }

        let para = Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .title(" Guarded Execution Flow (`via` / `when`) ")
                    .borders(Borders::ALL)
                    .border_style(tokens.border_style(app.focused_pane == 1)),
            );
        frame.render_widget(para, p1);
    }

    if let Some(p2) = panes[2] {
        let mut lines: Vec<Line<'_>> = Vec::new();
        if let Some(blast) = &app.blast_result {
            lines.push(Line::from(Span::styled(
                format!(
                    "Direct: {} · Transitive: {} · Callees: {}",
                    blast.direct_callers.len(),
                    blast.transitive_callers.len(),
                    blast.callees.len()
                ),
                Style::default().fg(tokens.fg_primary),
            )));
            lines.push(Line::from(Span::styled(
                format!(
                    "Contracts: {} · Affected Tests: {}",
                    blast.contract_consumers.len(),
                    blast.affected_tests.len()
                ),
                Style::default().fg(tokens.fg_secondary),
            )));
            for caller in blast.direct_callers.iter().take(5) {
                lines.push(Line::from(Span::styled(
                    format!("  ← {} ({}:{})", caller.name, caller.file_path, caller.start_line),
                    Style::default().fg(tokens.port_http),
                )));
            }
        }

        lines.push(Line::from(Span::styled(
            if app.simulate_active {
                "── Pre-Edit Simulate [s: ON] ──"
            } else {
                "── Pre-Edit Simulate [press `s`] ──"
            },
            Style::default()
                .fg(if app.simulate_active {
                    tokens.diff_broken
                } else {
                    tokens.accent_teal
                })
                .add_modifier(Modifier::BOLD),
        )));

        if let Some(sim) = &app.simulation_report {
            let ms = (sim.elapsed_us as f64) / 1000.0;
            lines.push(Line::from(Span::styled(
                format!("Run time: {ms:.2}ms (dry-run, 0 disk edits)"),
                Style::default().fg(tokens.fg_muted),
            )));
            lines.push(Line::from(Span::styled(
                format!(
                    "! {} broken callers · {} drifted contracts · {} tests",
                    sim.broken_callers.len(),
                    sim.drifted_contracts.len(),
                    sim.affected_tests.len()
                ),
                if sim.is_breaking {
                    tokens.hot_band_style()
                } else {
                    Style::default().fg(tokens.diff_added)
                },
            )));
            for bc in sim.broken_callers.iter().take(5) {
                let sev = match bc.severity {
                    BreakSeverity::Breaking => "!",
                    BreakSeverity::Warning => "~",
                };
                lines.push(Line::from(Span::styled(
                    format!("  {sev} {} ({}:{})", bc.name, bc.file_path, bc.line),
                    Style::default().fg(tokens.diff_broken),
                )));
            }
        }

        let para = Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .title(" Blast Radius & Simulate ")
                    .borders(Borders::ALL)
                    .border_style(tokens.border_style(app.focused_pane == 2)),
            );
        frame.render_widget(para, p2);
    }
}

// ============================================================================
// View 3 — Diff Subtraction (`main..HEAD`)
// ============================================================================

fn render_view_diff(frame: &mut Frame<'_>, area: Rect, app: &AppState, tokens: ThemeTokens) {
    let panes = split_three_panes(
        frame,
        area,
        app,
        tokens,
        [30, 42, 28],
        ["Changed", "Broken & Drift", "Affected Tests"],
    );

    if let Some(p0) = panes[0] {
        let mut items: Vec<ListItem<'_>> = Vec::new();
        for (idx, sym) in app.diff_symbols.iter().enumerate() {
            let prefix = if idx == app.diff_selected_idx { "▶ " } else { "  " };
            items.push(ListItem::new(Span::styled(
                format!("{prefix}~ {} ({}:{})", sym.name, sym.file_path, sym.start_line),
                if idx == app.diff_selected_idx {
                    tokens.selected_row_style()
                } else {
                    Style::default().fg(tokens.diff_modified)
                },
            )));
        }
        if items.is_empty() {
            items.push(ListItem::new(Span::styled(
                "No changed files in main..HEAD (press `d` to toggle subtraction)",
                tokens.muted_style(),
            )));
        }
        let list = List::new(items).block(
            Block::default()
                .title(format!(
                    " Diff Subtraction main..HEAD ({} files · {} sym) ",
                    app.diff_files.len(),
                    app.diff_symbols.len()
                ))
                .borders(Borders::ALL)
                .border_style(tokens.border_style(app.focused_pane == 0)),
        );
        frame.render_widget(list, p0);
    }

    if let Some(p1) = panes[1] {
        let mut lines = Vec::new();
        lines.push(Line::from(Span::styled(
            format!("── Broken Callers (! {}) ──", app.diff_broken_callers.len()),
            Style::default()
                .fg(tokens.diff_broken)
                .add_modifier(Modifier::BOLD),
        )));
        if app.diff_broken_callers.is_empty() {
            lines.push(Line::from(Span::styled(
                "  0 broken callers detected",
                Style::default().fg(tokens.diff_added),
            )));
        } else {
            for bc in app.diff_broken_callers.iter().take(10) {
                lines.push(Line::from(Span::styled(
                    format!("  ! {} ({}:{}) — {}", bc.name, bc.file_path, bc.line, bc.reason),
                    Style::default().fg(tokens.diff_broken),
                )));
            }
        }

        lines.push(Line::from(Span::styled(
            format!("── Drifted Contracts (! {}) ──", app.diff_drifted_contracts.len()),
            Style::default()
                .fg(tokens.diff_modified)
                .add_modifier(Modifier::BOLD),
        )));
        for c in app.diff_drifted_contracts.iter().take(8) {
            lines.push(Line::from(Span::styled(
                format!(
                    "  ! {} {} — {}",
                    c.contract_type.as_str(),
                    c.key,
                    c.drift_reason.as_deref().unwrap_or("schema drift")
                ),
                Style::default().fg(tokens.diff_broken),
            )));
        }

        let para = Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .title(" Structural Delta Detail ")
                    .borders(Borders::ALL)
                    .border_style(tokens.border_style(app.focused_pane == 1)),
            );
        frame.render_widget(para, p1);
    }

    if let Some(p2) = panes[2] {
        let mut lines = Vec::new();
        lines.push(Line::from(Span::styled(
            format!("{} Affected Tests Selected", app.diff_affected_tests.len()),
            tokens.accent_style(),
        )));
        for t in app.diff_affected_tests.iter().take(12) {
            lines.push(Line::from(vec![
                Span::styled(
                    format!(" {} ", AppState::evidence_tag(t.evidence)),
                    Style::default().fg(tokens.diff_added),
                ),
                Span::styled(
                    format!("{}::{}", t.file_path, t.test_name),
                    Style::default().fg(tokens.fg_primary),
                ),
            ]));
        }
        if app.diff_affected_tests.is_empty() {
            lines.push(Line::from(Span::styled(
                "No affected tests for current diff.",
                tokens.muted_style(),
            )));
        }
        let para = Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .title(" Affected Tests Only (TIA) ")
                    .borders(Borders::ALL)
                    .border_style(tokens.border_style(app.focused_pane == 2)),
            );
        frame.render_widget(para, p2);
    }
}

// ============================================================================
// View 4 — Contracts Split-Inspector (Producer <-> Consumer, 0 disk scans)
// ============================================================================

fn render_view_contracts(frame: &mut Frame<'_>, area: Rect, app: &AppState, tokens: ThemeTokens) {
    let panes = split_three_panes(
        frame,
        area,
        app,
        tokens,
        [28, 36, 36],
        ["Contracts", "Producer", "Consumers"],
    );
    let filtered = app.filtered_contracts();
    let selected_group = filtered.get(app.contract_selected_idx).copied();

    if let Some(p0) = panes[0] {
        let mut items: Vec<ListItem<'_>> = Vec::new();
        for (idx, g) in filtered.iter().enumerate() {
            let (glyph, color) = match g.status {
                ContractStatus::Matched => ("✓", tokens.diff_added),
                ContractStatus::Drift => ("!", tokens.diff_broken),
                ContractStatus::Orphan => ("?", tokens.diff_modified),
                ContractStatus::Undef => ("×", tokens.diff_removed),
            };
            let prefix = if idx == app.contract_selected_idx {
                "▶ "
            } else {
                "  "
            };
            items.push(ListItem::new(Line::from(vec![
                Span::styled(prefix, tokens.accent_style()),
                Span::styled(format!("{glyph} "), Style::default().fg(color)),
                Span::styled(
                    format!("{} ", g.contract_type.as_str().to_uppercase()),
                    Style::default().fg(tokens.port_http),
                ),
                Span::styled(
                    g.key.clone(),
                    if idx == app.contract_selected_idx {
                        tokens.selected_row_style()
                    } else {
                        Style::default().fg(tokens.fg_primary)
                    },
                ),
            ])));
        }
        if items.is_empty() {
            items.push(ListItem::new(Span::styled(
                "No persisted contracts in index (0 disk scans).",
                tokens.muted_style(),
            )));
        }

        let list = List::new(items).block(
            Block::default()
                .title(format!(
                    " Contracts ({} · {} drift) ",
                    filtered.len(),
                    app.contracts_report.drift_count
                ))
                .borders(Borders::ALL)
                .border_style(tokens.border_style(app.focused_pane == 0)),
        );
        frame.render_widget(list, p0);
    }

    if let Some(p1) = panes[1] {
        let mut lines = Vec::new();
        if let Some(g) = selected_group {
            lines.push(Line::from(Span::styled(
                format!("{} {} [{:?}]", g.contract_type.as_str().to_uppercase(), g.key, g.status),
                tokens.accent_style(),
            )));
            for ep in &g.producers {
                lines.push(Line::from(Span::styled(
                    format!(
                        "Producer: {}:{} {}",
                        ep.file_path,
                        ep.line,
                        ep.symbol_name.as_deref().unwrap_or("")
                    ),
                    Style::default().fg(tokens.diff_added),
                )));
            }
            for ep in g.migrations.iter().chain(&g.schemas) {
                lines.push(Line::from(Span::styled(
                    format!("Schema/Mig: {}:{}", ep.file_path, ep.line),
                    Style::default().fg(tokens.diff_modified),
                )));
            }
            lines.extend(render_syntax_lines(&app.contract_producer_lines, None, tokens));
        } else {
            lines.push(Line::from(Span::styled(
                "Select a contract to inspect Producer & Schema.",
                tokens.muted_style(),
            )));
        }
        let para = Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .title(" Producer <-> Schema ")
                    .borders(Borders::ALL)
                    .border_style(tokens.border_style(app.focused_pane == 1)),
            );
        frame.render_widget(para, p1);
    }

    if let Some(p2) = panes[2] {
        let mut lines = Vec::new();
        if let Some(g) = selected_group {
            lines.push(Line::from(Span::styled(
                format!("{} Consumer(s)", g.consumers.len()),
                tokens.accent_style(),
            )));
            if let Some(reason) = &g.drift_reason {
                lines.push(Line::from(Span::styled(
                    format!("! DRIFT: {reason}"),
                    tokens.hot_band_style(),
                )));
            }
            for ep in &g.consumers {
                lines.push(Line::from(Span::styled(
                    format!(
                        "Consumer: {}:{} {}",
                        ep.file_path,
                        ep.line,
                        ep.symbol_name.as_deref().unwrap_or("")
                    ),
                    Style::default().fg(tokens.port_http),
                )));
            }
            lines.extend(render_syntax_lines(&app.contract_consumer_lines, None, tokens));
        } else {
            lines.push(Line::from(Span::styled(
                "Select a contract to inspect Consumers.",
                tokens.muted_style(),
            )));
        }
        let para = Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .title(" Consumers (Split-Inspector) ")
                    .borders(Borders::ALL)
                    .border_style(tokens.border_style(app.focused_pane == 2)),
            );
        frame.render_widget(para, p2);
    }
}

// ============================================================================
// View 5 — Hygiene (Dead + Orphans + 18-Bucket Accounting + Active Ignores)
// ============================================================================

fn render_view_hygiene(frame: &mut Frame<'_>, area: Rect, app: &AppState, tokens: ThemeTokens) {
    // Always keep the Active Ignore Sources summary strip visible at the bottom of View 5
    // across all 3 responsive breakpoints (including compact 80x24)!
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(4), Constraint::Length(3)])
        .split(area);

    let panes = split_three_panes(
        frame,
        vertical[0],
        app,
        tokens,
        [34, 38, 28],
        ["Findings", "Evidence", "18-Bucket & Prune"],
    );

    if let Some(p0) = panes[0] {
        let mut items: Vec<ListItem<'_>> = Vec::new();
        match app.hygiene_tab {
            HygieneTab::DeadSymbols => {
                for (idx, sym) in app.dead_code.dead_symbols.iter().enumerate() {
                    let staged = app.basket.contains_key(&format!("dead:{}", sym.nid.raw()));
                    let mark = if staged { "[x]" } else { "[ ]" };
                    let prefix = if idx == app.hygiene_selected_idx {
                        "▶"
                    } else {
                        " "
                    };
                    items.push(ListItem::new(Span::styled(
                        format!("{prefix}{mark} {} ({}:{})", sym.name, sym.file_path, sym.start_line),
                        if idx == app.hygiene_selected_idx {
                            tokens.selected_row_style()
                        } else {
                            Style::default().fg(tokens.fg_primary)
                        },
                    )));
                }
                if items.is_empty() {
                    items.push(ListItem::new(Span::styled(
                        "0 unreferenced private symbols",
                        Style::default().fg(tokens.diff_added),
                    )));
                }
            }
            HygieneTab::OrphanFiles => {
                for (idx, orphan) in app.unreachable_files.orphans.iter().enumerate() {
                    let staged = app
                        .basket
                        .contains_key(&format!("orphan:{}", orphan.file_id.raw()));
                    let mark = if staged { "[x]" } else { "[ ]" };
                    let prefix = if idx == app.hygiene_selected_idx {
                        "▶"
                    } else {
                        " "
                    };
                    items.push(ListItem::new(Span::styled(
                        format!("{prefix}{mark} {} ({} sym)", orphan.path, orphan.node_count),
                        if idx == app.hygiene_selected_idx {
                            tokens.selected_row_style()
                        } else {
                            Style::default().fg(tokens.fg_primary)
                        },
                    )));
                }
                if items.is_empty() {
                    items.push(ListItem::new(Span::styled(
                        "0 standalone unreachable orphan files",
                        Style::default().fg(tokens.diff_added),
                    )));
                }
            }
        }

        let list = List::new(items).block(
            Block::default()
                .title(format!(
                    " Hygiene: Dead({}) · Orphans({}) [`o`] ",
                    app.dead_code.dead_symbols.len(),
                    app.unreachable_files.orphans.len()
                ))
                .borders(Borders::ALL)
                .border_style(tokens.border_style(app.focused_pane == 0)),
        );
        frame.render_widget(list, p0);
    }

    if let Some(p1) = panes[1] {
        let mut lines = Vec::new();
        lines.push(Line::from(Span::styled(
            "⚠ No static ref in index — dynamic use is possible.",
            Style::default().fg(tokens.diff_modified),
        )));
        match app.hygiene_tab {
            HygieneTab::DeadSymbols => {
                if let Some(sym) = app.dead_code.dead_symbols.get(app.hygiene_selected_idx) {
                    lines.push(Line::from(Span::styled(
                        format!(
                            "{} {} ({}:{}-{})",
                            sym.kind.as_str(),
                            sym.qualified_name,
                            sym.file_path,
                            sym.start_line,
                            sym.end_line
                        ),
                        tokens.accent_style(),
                    )));
                    let src = app
                        .engine
                        .read_source_lines(
                            &sym.file_path,
                            sym.start_line,
                            sym.end_line.min(sym.start_line + 14),
                        )
                        .unwrap_or_default();
                    lines.extend(render_syntax_lines(&src, Some(sym.start_line), tokens));
                }
            }
            HygieneTab::OrphanFiles => {
                if let Some(o) = app.unreachable_files.orphans.get(app.hygiene_selected_idx) {
                    lines.push(Line::from(Span::styled(
                        format!("Orphan File: {} [{}] ({})", o.path, o.pkg_name, o.language),
                        tokens.accent_style(),
                    )));
                    let src = app.engine.read_source_lines(&o.path, 1, 16).unwrap_or_default();
                    lines.extend(render_syntax_lines(&src, None, tokens));
                }
            }
        }
        if let Some(sim) = &app.hygiene_sim_report {
            lines.push(Line::from(Span::styled(
                format!(
                    "Safe-prune sim: {} broken callers · {} tests",
                    sim.broken_callers.len(),
                    sim.affected_tests.len()
                ),
                Style::default().fg(if sim.is_breaking {
                    tokens.diff_broken
                } else {
                    tokens.diff_added
                }),
            )));
        }

        let para = Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .title(" Evidence & Source Preview ")
                    .borders(Borders::ALL)
                    .border_style(tokens.border_style(app.focused_pane == 1)),
            );
        frame.render_widget(para, p1);
    }

    if let Some(p2) = panes[2] {
        let mut lines = Vec::new();
        lines.push(Line::from(Span::styled(
            format!(
                "{} inspected · {} excluded ({} buckets)",
                app.dead_code.total_symbols_inspected,
                app.dead_code.exclusion_total,
                ExclusionBucket::COUNT
            ),
            tokens.accent_style(),
        )));
        for (bucket, count) in app.top_exclusion_buckets().into_iter().take(10) {
            lines.push(Line::from(Span::styled(
                format!("  {:>4}  {}", count, bucket.as_str()),
                if count > 0 {
                    Style::default().fg(tokens.fg_secondary)
                } else {
                    tokens.muted_style()
                },
            )));
        }
        let para = Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .title(" 18-Bucket Exclusion Accounting ")
                    .borders(Borders::ALL)
                    .border_style(tokens.border_style(app.focused_pane == 2)),
            );
        frame.render_widget(para, p2);
    }

    let ignore_line = app.ignore_summary.format_summary_line();
    let ignore_box = Paragraph::new(Line::from(vec![
        Span::styled(ignore_line, Style::default().fg(tokens.fg_primary)),
    ]))
    .wrap(Wrap { trim: false })
    .block(
        Block::default()
            .title(format!(
                " Active Ignore Sources ({} excluded · {} buckets accounted) ",
                app.ignore_summary.excluded_count,
                ExclusionBucket::COUNT
            ))
            .borders(Borders::ALL)
            .border_style(tokens.border_style(false)),
    );
    frame.render_widget(ignore_box, vertical[1]);
}

// ============================================================================
// View 6 — Agent Tail & Context-Packet Basket
// ============================================================================

fn render_view_agent_basket(frame: &mut Frame<'_>, area: Rect, app: &AppState, tokens: ThemeTokens) {
    let panes = split_three_panes(
        frame,
        area,
        app,
        tokens,
        [34, 32, 34],
        ["Agent Tail", "Basket", "@1= Preview"],
    );

    if let Some(p0) = panes[0] {
        let mut items: Vec<ListItem<'_>> = Vec::new();
        for ev in app.agent_tail.iter().take(20) {
            let color = if ev.is_fallback {
                tokens.diff_broken
            } else {
                tokens.diff_added
            };
            items.push(ListItem::new(Line::from(vec![
                Span::styled(format!("{} ", ev.status), Style::default().fg(color)),
                Span::styled(
                    format!("{} ", ev.tool),
                    Style::default().fg(tokens.accent_teal),
                ),
                Span::styled(
                    format!("{} ({:.1}ms) ", ev.query, ev.latency_ms),
                    Style::default().fg(tokens.fg_primary),
                ),
                Span::styled(ev.note.clone(), tokens.muted_style()),
            ])));
        }
        if items.is_empty() {
            items.push(ListItem::new(Span::styled(
                "No recent agent telemetry yet (.panograph/telemetry.jsonl)",
                tokens.muted_style(),
            )));
        }
        let list = List::new(items).block(
            Block::default()
                .title(format!(" Live Agent Query Tail ({}) ", app.agent_tail.len()))
                .borders(Borders::ALL)
                .border_style(tokens.border_style(app.focused_pane == 0)),
        );
        frame.render_widget(list, p0);
    }

    if let Some(p1) = panes[1] {
        let mut items: Vec<ListItem<'_>> = Vec::new();
        for (idx, item) in app.basket.items().iter().enumerate() {
            let prefix = if idx == app.basket_selected_idx {
                "▶ "
            } else {
                "  "
            };
            items.push(ListItem::new(Line::from(vec![
                Span::styled(prefix, tokens.accent_style()),
                Span::styled(
                    format!("[{}] ", item.mode.badge()),
                    Style::default().fg(tokens.accent_primary),
                ),
                Span::styled(
                    item.title.clone(),
                    if idx == app.basket_selected_idx {
                        tokens.selected_row_style()
                    } else {
                        Style::default().fg(tokens.fg_primary)
                    },
                ),
                Span::styled(
                    format!(" (~{} tok)", item.estimated_tokens),
                    tokens.muted_style(),
                ),
            ])));
        }
        if items.is_empty() {
            items.push(ListItem::new(Span::styled(
                "Basket empty — press Space in Views 1-5 to stage symbols, flows, or contracts.",
                tokens.muted_style(),
            )));
        }
        let list = List::new(items).block(
            Block::default()
                .title(format!(
                    " Context-Packet Basket ({} · ~{} tok) ",
                    app.basket.len(),
                    app.basket.total_tokens_estimate()
                ))
                .borders(Borders::ALL)
                .border_style(tokens.border_style(app.focused_pane == 1)),
        );
        frame.render_widget(list, p1);
    }

    if let Some(p2) = panes[2] {
        let packet = app.basket.render_packet(&app.engine);
        let lines: Vec<Line<'_>> = packet
            .lines()
            .take(40)
            .map(|l| {
                let style = if l.starts_with("PATHS:")
                    || l.starts_with("FLOW:")
                    || l.starts_with("CONTRACTS:")
                    || l.starts_with("SRC:")
                {
                    tokens.accent_style()
                } else {
                    Style::default().fg(tokens.fg_secondary)
                };
                Line::from(Span::styled(l.to_string(), style))
            })
            .collect();
        let para = Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .title(" Lossless PATHS: @1= Preview (`y` copy · `p` file) ")
                    .borders(Borders::ALL)
                    .border_style(tokens.border_style(app.focused_pane == 2)),
            );
        frame.render_widget(para, p2);
    }
}

// ============================================================================
// Inline `pano-viz` Preview Overlay (`v`) & Help Modal (`?`)
// ============================================================================

fn render_preview_overlay(frame: &mut Frame<'_>, area: Rect, app: &AppState, tokens: ThemeTokens) {
    let popup = centered_rect(area, 86, 78);
    frame.render_widget(Clear, popup);

    let text = app
        .preview_text
        .as_deref()
        .unwrap_or("(no preview available)");
    let lines: Vec<Line<'_>> = text
        .lines()
        .map(|l| Line::from(Span::styled(l.to_string(), Style::default().fg(tokens.fg_primary))))
        .collect();

    let modal = Paragraph::new(lines)
        .style(tokens.base_style())
        .block(
            Block::default()
                .title(format!(
                    " pano-viz Inline Preview ({}) — press `v` or `Esc` to close ",
                    app.active_view.tab_label()
                ))
                .borders(Borders::ALL)
                .border_style(tokens.border_style(true)),
        );
    frame.render_widget(modal, popup);
}

fn render_help_overlay(frame: &mut Frame<'_>, area: Rect, tokens: ThemeTokens) {
    let popup = centered_rect(area, 72, 70);
    frame.render_widget(Clear, popup);

    let rows = vec![
        " 1..6       Switch views (Explore / Flow / Diff / Contracts / Hygiene / Agent)",
        " j/k / ↑↓   Navigate list rows (SGR mouse click & wheel supported)",
        " h/l / Tab  Switch focused pane / compact sub-tab   z: zoom pane 100%",
        " / / Ctrl+K Live <2ms fuzzy search in View 1        f: filter pkg / drift",
        " Space      Stage or unstage focused symbol/flow/contract into Basket",
        " m          Cycle Basket item inclusion mode (Body | Signature | Tree)",
        " y          Copy lossless PATHS: @1= packet via OSC-52 + clipboard",
        " p          Export lossless packet to .panograph-packet.txt",
        " d          Toggle Diff Subtraction (main..HEAD)",
        " s          Toggle <10ms Pre-Edit Simulate (View 2) / safe-prune (View 5)",
        " e          Open focused file:line in $VISUAL / $EDITOR (clean suspend)",
        " v          Toggle inline pano-viz preview overlay",
        " g          Start/stop 127.0.0.1:0 bidirectional browser sync (zero-tokio)",
        " t          Toggle DarkPaper / LightPaper WCAG AA theme",
        " ? / q      Toggle help / Quit cleanly",
    ];
    let lines: Vec<Line<'_>> = rows
        .into_iter()
        .map(|r| Line::from(Span::styled(r, Style::default().fg(tokens.fg_primary))))
        .collect();

    let modal = Paragraph::new(lines)
        .style(tokens.base_style())
        .block(
            Block::default()
                .title(" Panograph TUI Keybindings (Esc / ? to close) ")
                .borders(Borders::ALL)
                .border_style(tokens.border_style(true)),
        );
    frame.render_widget(modal, popup);
}

fn centered_rect(area: Rect, percent_x: u16, percent_y: u16) -> Rect {
    let v = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(v[1])[1]
}

fn short_kind_glyph(kind: pano_core::NodeKind) -> &'static str {
    match kind {
        pano_core::NodeKind::Function | pano_core::NodeKind::Method => "ƒ",
        pano_core::NodeKind::Struct | pano_core::NodeKind::Class => "S",
        pano_core::NodeKind::Trait | pano_core::NodeKind::Interface | pano_core::NodeKind::Protocol => "T",
        pano_core::NodeKind::Enum => "E",
        pano_core::NodeKind::Route => "R",
        pano_core::NodeKind::Component => "C",
        _ => "·",
    }
}

/// Fast near-monochrome syntax highlighting using WCAG AA Paper/Ink tokens.
fn render_syntax_lines(
    source_lines: &[(u32, String)],
    highlight_line: Option<u32>,
    tokens: ThemeTokens,
) -> Vec<Line<'static>> {
    if source_lines.is_empty() {
        return vec![Line::from(Span::styled(
            "(source lines unavailable)",
            tokens.muted_style(),
        ))];
    }

    source_lines
        .iter()
        .take(36)
        .map(|(ln, text)| {
            let is_hl = highlight_line == Some(*ln);
            let marker = if is_hl { "▶" } else { " " };
            let trimmed = text.trim_start();
            let code_style = if trimmed.starts_with("//") || trimmed.starts_with('#') {
                Style::default().fg(tokens.fg_muted)
            } else if trimmed.starts_with("pub ")
                || trimmed.starts_with("fn ")
                || trimmed.starts_with("async fn ")
                || trimmed.starts_with("def ")
                || trimmed.starts_with("func ")
                || trimmed.starts_with("export ")
            {
                Style::default()
                    .fg(tokens.accent_teal)
                    .add_modifier(Modifier::BOLD)
            } else if trimmed.starts_with("if ") || trimmed.starts_with("match ") {
                Style::default().fg(tokens.diff_modified)
            } else if is_hl {
                tokens.selected_row_style()
            } else {
                Style::default().fg(tokens.fg_primary)
            };

            Line::from(vec![
                Span::styled(
                    format!("{marker}{ln:>4} │ "),
                    Style::default().fg(if is_hl {
                        tokens.accent_primary
                    } else {
                        tokens.fg_line_num
                    }),
                ),
                Span::styled(text.clone(), code_style),
            ])
        })
        .collect()
}
