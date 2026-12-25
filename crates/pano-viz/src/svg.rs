//! Standalone GitHub-safe presentation `.svg` renderer (`pano-viz::svg`).
//!
//! Safety guarantees:
//! - Pure presentation primitives (`<rect>`, `<path>`, `<line>`, `<circle>`, `<polygon>`, `<text>`, `<g>`, `<title>`).
//! - ZERO `<script>`, ZERO `<foreignObject>`, ZERO external URLs (only `xmlns="http://www.w3.org/2000/svg"`).
//! - Verified WCAG AA Paper/Ink literal hex palette.
//! - Cross-platform bit-identical SHA-256 output.

use std::fmt::Write as _;

use sha2::{Digest, Sha256};

use crate::ir::{
    BundledCallPill, ComponentCard, CompoundPackage, DiffStatus, DynamicBoundaryCap, Palette,
    Point2D, PortSide, TestStatus, ThemeMode, VizGraph, fmt_px, round_half,
};
use crate::layout::{compute_focus_cone, layout_graph};

/// Compute the lowercase hex SHA-256 digest of a rendered SVG document.
#[must_use]
pub fn svg_sha256(svg: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(svg.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Lay out a clone (if needed) and render a standalone GitHub-safe SVG string.
///
/// If `graph.stats.canvas_width <= 0.0`, runs [`layout_graph`] on an internal clone first.
#[must_use]
pub fn render_svg(graph: &VizGraph, theme: ThemeMode) -> String {
    if graph.stats.canvas_width <= 0.0 || graph.packages.iter().any(|p| p.rect.is_none()) {
        let mut laid_out = graph.clone();
        layout_graph(&mut laid_out);
        return render_laid_out_svg(&laid_out, theme);
    }
    render_laid_out_svg(graph, theme)
}

/// Render an already laid-out [`VizGraph`] directly into a deterministic SVG document.
#[must_use]
pub fn render_laid_out_svg(graph: &VizGraph, theme: ThemeMode) -> String {
    let pal = Palette::for_theme(theme);
    let cone = compute_focus_cone(graph);
    let w = round_half(graph.stats.canvas_width.max(480.0));
    let h = round_half(graph.stats.canvas_height.max(260.0));

    let mut out = String::with_capacity(16 * 1024);
    let _ = writeln!(
        &mut out,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{}\" height=\"{}\" viewBox=\"0 0 {} {}\" role=\"img\" aria-label=\"Panograph {}\" font-family=\"ui-monospace,SFMono-Regular,Menlo,Consolas,monospace\">",
        fmt_px(w),
        fmt_px(h),
        fmt_px(w),
        fmt_px(h),
        xml_escape(&graph.repo_name),
    );
    let _ = writeln!(
        &mut out,
        "<title>{} ({})</title>",
        xml_escape(&graph.repo_name),
        graph.mode.label()
    );

    // Canvas background.
    let _ = writeln!(
        &mut out,
        "<rect x=\"0\" y=\"0\" width=\"{}\" height=\"{}\" fill=\"{}\"/>",
        fmt_px(w),
        fmt_px(h),
        pal.bg_base
    );

    // Header bar.
    render_header_bar(&mut out, graph, pal, w);

    // Layer 1: CompoundPackage containers.
    out.push_str("<g class=\"viz-packages\">\n");
    for pkg in &graph.packages {
        render_package(&mut out, pkg, graph, pal);
    }
    out.push_str("</g>\n");

    // Layer 2: Edge curves (behind cards/pills for clean visual hierarchy).
    out.push_str("<g class=\"viz-edges\">\n");
    for pill in &graph.pills {
        if pill.hidden_transitive || pill.route.is_none() {
            continue;
        }
        render_edge_curve(&mut out, pill, pal, cone.pill(&pill.id));
    }
    out.push_str("</g>\n");

    // Layer 3: ComponentCards + TypedPorts.
    out.push_str("<g class=\"viz-cards\">\n");
    for card in &graph.cards {
        if card.rect.is_none() || !card.is_active() {
            continue;
        }
        render_card(&mut out, card, pal, cone.card(&card.id));
    }
    out.push_str("</g>\n");

    // Layer 4: DynamicBoundaryCaps ("Where the graph stops").
    if !graph.boundaries.is_empty() {
        out.push_str("<g class=\"viz-boundaries\">\n");
        for boundary in &graph.boundaries {
            render_boundary_cap(&mut out, boundary, graph, pal);
        }
        out.push_str("</g>\n");
    }

    // Layer 5: Clickable BundledCallPills (on top, guaranteed collision-free AABB).
    out.push_str("<g class=\"viz-pills\">\n");
    for pill in &graph.pills {
        if pill.hidden_transitive || pill.route.is_none() {
            continue;
        }
        render_pill_badge(&mut out, pill, pal, cone.pill(&pill.id));
    }
    out.push_str("</g>\n");

    out.push_str("</svg>\n");
    out
}

fn render_header_bar(out: &mut String, graph: &VizGraph, pal: Palette, w: f32) {
    let _ = writeln!(
        out,
        "<g class=\"viz-header\"><rect x=\"0\" y=\"0\" width=\"{}\" height=\"40\" fill=\"{}\"/><line x1=\"0\" y1=\"40\" x2=\"{}\" y2=\"40\" stroke=\"{}\" stroke-width=\"1\"/>",
        fmt_px(w),
        pal.bg_elev,
        fmt_px(w),
        pal.ui_rule
    );
    let ref_desc = match &graph.base_ref {
        Some(base) => format!("{base}..{}", graph.head_ref),
        None => graph.head_ref.clone(),
    };
    let title = format!(
        "PANOGRAPH · {} · {} · {}",
        graph.repo_name,
        graph.mode.label(),
        ref_desc
    );
    let _ = writeln!(
        out,
        "<text x=\"16\" y=\"25\" fill=\"{}\" font-size=\"12\" font-weight=\"700\">{}</text>",
        pal.fg_primary,
        xml_escape(&truncate_chars(&title, 72))
    );

    let mut summary = format!(
        "{}/{} cards · {} pills",
        graph.stats.visible_cards, graph.stats.total_cards_raw, graph.stats.bundled_pills
    );
    if graph.stats.folded_packages > 0 {
        let _ = write!(&mut summary, " · {} pkg folded", graph.stats.folded_packages);
    }
    if graph.stats.hidden_shortcuts_count > 0 {
        let _ = write!(
            &mut summary,
            " · {} shortcuts hidden",
            graph.stats.hidden_shortcuts_count
        );
    }
    if graph.stats.hidden_unchanged_count > 0 {
        let _ = write!(
            &mut summary,
            " · {} unchanged hidden",
            graph.stats.hidden_unchanged_count
        );
    }
    let _ = writeln!(
        out,
        "<text x=\"{}\" y=\"25\" text-anchor=\"end\" fill=\"{}\" font-size=\"11\">{}</text></g>",
        fmt_px(w - 16.0),
        pal.fg_secondary,
        xml_escape(&summary)
    );
}

fn render_package(out: &mut String, pkg: &CompoundPackage, graph: &VizGraph, pal: Palette) {
    let Some(r) = pkg.rect else {
        return;
    };
    let border_color = if pkg.diff_status.is_changed() {
        pal.diff_color(pkg.diff_status)
    } else {
        pal.ui_rule
    };
    let fill = if pkg.collapsed {
        pal.bg_sel
    } else {
        pal.bg_elev
    };
    let dash = if pkg.is_generated {
        " stroke-dasharray=\"4 3\""
    } else {
        ""
    };
    let opacity = if pkg.is_generated { " opacity=\"0.78\"" } else { "" };

    let _ = writeln!(
        out,
        "<g class=\"viz-pkg\" data-pkg-id=\"{}\" data-collapsed=\"{}\"{}>",
        xml_escape(&pkg.id),
        pkg.collapsed,
        opacity
    );
    let _ = writeln!(
        out,
        "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"8\" fill=\"{}\" stroke=\"{}\" stroke-width=\"{}\"{}/>",
        fmt_px(r.x),
        fmt_px(r.y),
        fmt_px(r.w),
        fmt_px(r.h),
        fill,
        border_color,
        if pkg.diff_status.is_changed() { "1.5" } else { "1" },
        dash
    );

    // Header band inside package.
    let fold_glyph = if pkg.collapsed { "▸" } else { "▾" };
    let header_title = format!("{fold_glyph} {}", pkg.name);
    let _ = writeln!(
        out,
        "<text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"12\" font-weight=\"700\">{}</text>",
        fmt_px(r.x + 12.0),
        fmt_px(r.y + 22.0),
        pal.fg_primary,
        xml_escape(&truncate_chars(&header_title, 28))
    );

    // Right-side R-weight / island badge + language tag.
    let r_badge = if pkg.is_island {
        format!("{} · island", pkg.language)
    } else {
        format!("{} · R={}", pkg.language, pkg.direct_dependents_r)
    };
    let _ = writeln!(
        out,
        "<text x=\"{}\" y=\"{}\" text-anchor=\"end\" fill=\"{}\" font-size=\"10\">{}</text>",
        fmt_px(r.right() - 12.0),
        fmt_px(r.y + 21.0),
        pal.fg_muted,
        xml_escape(&r_badge)
    );

    if pkg.collapsed {
        let card_count = graph
            .cards
            .iter()
            .filter(|c| c.package_id == pkg.id)
            .count();
        let edge_count = graph
            .pills
            .iter()
            .filter(|p| {
                graph
                    .cards
                    .iter()
                    .any(|c| (c.id == p.src_card || c.id == p.dst_card) && c.package_id == pkg.id)
            })
            .count();
        let proxy = if pkg.hidden_unchanged_cards > 0 {
            format!("+{} cards ({} unchanged hidden)", card_count, pkg.hidden_unchanged_cards)
        } else {
            format!("+{card_count} cards · {edge_count} edges · R={}", pkg.direct_dependents_r)
        };
        let _ = writeln!(
            out,
            "<text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"11\">{}</text>",
            fmt_px(r.x + 12.0),
            fmt_px(r.y + 52.0),
            pal.fg_secondary,
            xml_escape(&truncate_chars(&proxy, 34))
        );
    } else if pkg.hidden_unchanged_cards > 0 {
        let note = format!("{} unchanged hidden", pkg.hidden_unchanged_cards);
        let _ = writeln!(
            out,
            "<text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"10\">{}</text>",
            fmt_px(r.x + 12.0),
            fmt_px(r.bottom() - 8.0),
            pal.fg_muted,
            xml_escape(&note)
        );
    }

    out.push_str("</g>\n");
}

fn render_card(out: &mut String, card: &ComponentCard, pal: Palette, opacity: f32) {
    let Some(r) = card.rect else {
        return;
    };
    let border = if card.diff_status.is_changed() {
        pal.diff_color(card.diff_status)
    } else {
        pal.card_stroke
    };
    let fill = if card.diff_status == DiffStatus::Broken {
        pal.bg_hot
    } else {
        pal.card_fill
    };
    let stroke_w = if card.diff_status.is_changed() {
        "1.8"
    } else {
        "1.2"
    };

    let _ = writeln!(
        out,
        "<g class=\"viz-card\" data-card-id=\"{}\" data-pkg-id=\"{}\" data-diff=\"{:?}\" opacity=\"{:.2}\">",
        xml_escape(&card.id),
        xml_escape(&card.package_id),
        card.diff_status,
        opacity
    );
    let _ = writeln!(
        out,
        "<title>{} ({}:{}-{})</title>",
        xml_escape(&card.title),
        xml_escape(&card.file_path),
        card.line_start,
        card.line_end
    );
    let _ = writeln!(
        out,
        "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"6\" fill=\"{}\" stroke=\"{}\" stroke-width=\"{}\"/>",
        fmt_px(r.x),
        fmt_px(r.y),
        fmt_px(r.w),
        fmt_px(r.h),
        fill,
        border,
        stroke_w
    );
    // Header divider.
    let _ = writeln!(
        out,
        "<line x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\" stroke=\"{}\" stroke-width=\"1\"/>",
        fmt_px(r.x),
        fmt_px(r.y + 40.0),
        fmt_px(r.right()),
        fmt_px(r.y + 40.0),
        pal.ui_rule
    );

    // Title + diff glyph.
    let title_text = if card.diff_status.is_changed() {
        format!("{} {}", card.diff_status.glyph(), card.title)
    } else {
        card.title.clone()
    };
    let _ = writeln!(
        out,
        "<text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"12\" font-weight=\"700\">{}</text>",
        fmt_px(r.x + 10.0),
        fmt_px(r.y + 18.0),
        pal.fg_primary,
        xml_escape(&truncate_chars(&title_text, 24))
    );

    // Test status indicator dot on top right.
    let (test_color, test_txt) = match card.test_status {
        TestStatus::Observed(n) => (pal.trust_observed, format!("✓{n}")),
        TestStatus::Static(n) => (pal.fg_secondary, format!("○{n}")),
        TestStatus::Untested => (pal.trust_untested, String::from("⚠0")),
    };
    let _ = writeln!(
        out,
        "<text x=\"{}\" y=\"{}\" text-anchor=\"end\" fill=\"{}\" font-size=\"10\" font-weight=\"600\">{}</text>",
        fmt_px(r.right() - 10.0),
        fmt_px(r.y + 17.0),
        test_color,
        xml_escape(&test_txt)
    );

    // Subtitle: signature or kind.
    let sub = if card.signature.is_empty() {
        format!("{:?}", card.kind)
    } else {
        card.signature.clone()
    };
    let _ = writeln!(
        out,
        "<text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"10\">{}</text>",
        fmt_px(r.x + 10.0),
        fmt_px(r.y + 33.0),
        pal.fg_secondary,
        xml_escape(&truncate_chars(&sub, 34))
    );

    // Typed ports (In on left, Out on right).
    for port in &card.ports {
        let Some(anchor) = port.anchor else {
            continue;
        };
        let pcolor = if port.diff_status.is_changed() {
            pal.diff_color(port.diff_status)
        } else {
            pal.port_color(port.kind)
        };
        let _ = writeln!(
            out,
            "<circle cx=\"{}\" cy=\"{}\" r=\"4\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1\"/>",
            fmt_px(anchor.x),
            fmt_px(anchor.y),
            pcolor,
            pal.card_fill
        );
        match port.side {
            PortSide::In => {
                let _ = writeln!(
                    out,
                    "<text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"10\">{}</text>",
                    fmt_px(anchor.x + 8.0),
                    fmt_px(anchor.y + 3.5),
                    pal.fg_secondary,
                    xml_escape(&truncate_chars(&port.label, 18))
                );
            }
            PortSide::Out => {
                let _ = writeln!(
                    out,
                    "<text x=\"{}\" y=\"{}\" text-anchor=\"end\" fill=\"{}\" font-size=\"10\">{}</text>",
                    fmt_px(anchor.x - 8.0),
                    fmt_px(anchor.y + 3.5),
                    pal.fg_secondary,
                    xml_escape(&truncate_chars(&port.label, 18))
                );
            }
        }
    }

    // Footer: file:line + effect badges.
    let file_base = card
        .file_path
        .rsplit('/')
        .next()
        .unwrap_or(&card.file_path);
    let loc = format!("{file_base}:{}", card.line_start);
    let _ = writeln!(
        out,
        "<text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"9.5\">{}</text>",
        fmt_px(r.x + 10.0),
        fmt_px(r.bottom() - 8.0),
        pal.fg_secondary,
        xml_escape(&truncate_chars(&loc, 24))
    );

    if !card.effects.is_empty() {
        let eff: String = card
            .effects
            .iter()
            .take(3)
            .map(|e| format!("[{}]", e.badge()))
            .collect::<Vec<_>>()
            .join(" ");
        let _ = writeln!(
            out,
            "<text x=\"{}\" y=\"{}\" text-anchor=\"end\" fill=\"{}\" font-size=\"9.5\" font-weight=\"600\">{}</text>",
            fmt_px(r.right() - 10.0),
            fmt_px(r.bottom() - 8.0),
            pal.accent_primary,
            xml_escape(&eff)
        );
    }

    out.push_str("</g>\n");
}

fn render_edge_curve(out: &mut String, pill: &BundledCallPill, pal: Palette, opacity: f32) {
    let Some(route) = &pill.route else {
        return;
    };
    let color = if pill.diff_status.is_changed() {
        pal.diff_color(pill.diff_status)
    } else if pill.is_back_edge {
        pal.accent_primary
    } else {
        pal.port_color(pill.port_kind)
    };
    let dash = if pill.confidence_min < 0.6 {
        " stroke-dasharray=\"2 4\""
    } else if pill.synthesized_by.is_some() || pill.is_back_edge {
        " stroke-dasharray=\"6 4\""
    } else {
        ""
    };
    let stroke_w = if pill.diff_status == DiffStatus::Broken || pill.observed {
        "2"
    } else {
        "1.5"
    };

    let _ = writeln!(
        out,
        "<g class=\"viz-edge\" data-pill-id=\"{}\" data-src-card=\"{}\" data-dst-card=\"{}\" opacity=\"{:.2}\">",
        xml_escape(&pill.id),
        xml_escape(&pill.src_card),
        xml_escape(&pill.dst_card),
        opacity
    );
    let _ = writeln!(
        out,
        "<path d=\"{}\" fill=\"none\" stroke=\"{}\" stroke-width=\"{}\"{}/>",
        route.path_d, color, stroke_w, dash
    );
    // Inline arrowhead polygon (zero marker URL refs for maximum SVG sanitizer portability).
    let arrow_pts = arrowhead_polygon(route.arrow_from, route.arrow_tip);
    let _ = writeln!(
        out,
        "<polygon points=\"{arrow_pts}\" fill=\"{color}\"/>"
    );
    out.push_str("</g>\n");
}

fn render_pill_badge(out: &mut String, pill: &BundledCallPill, pal: Palette, opacity: f32) {
    let Some(route) = &pill.route else {
        return;
    };
    let pr = route.pill_rect;
    let color = if pill.diff_status.is_changed() {
        pal.diff_color(pill.diff_status)
    } else {
        pal.port_color(pill.port_kind)
    };
    let bg = if pill.diff_status == DiffStatus::Broken {
        pal.bg_hot
    } else {
        pal.bg_base
    };

    let mut tooltip = format!(
        "{} -> {} ({} x{})",
        pill.src_card,
        pill.dst_card,
        pill.port_kind.badge(),
        pill.edge_count
    );
    if let Some(g) = &pill.guard_summary {
        let _ = write!(&mut tooltip, " · {g}");
    }
    if let Some(s) = &pill.synthesized_by {
        let _ = write!(&mut tooltip, " · synth:{s}");
    }

    let _ = writeln!(
        out,
        "<g class=\"viz-pill\" data-pill-id=\"{}\" data-src-card=\"{}\" data-dst-card=\"{}\" opacity=\"{:.2}\">",
        xml_escape(&pill.id),
        xml_escape(&pill.src_card),
        xml_escape(&pill.dst_card),
        opacity
    );
    let _ = writeln!(out, "<title>{}</title>", xml_escape(&tooltip));
    let _ = writeln!(
        out,
        "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"10\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1.2\"/>",
        fmt_px(pr.x),
        fmt_px(pr.y),
        fmt_px(pr.w),
        fmt_px(pr.h),
        bg,
        color
    );
    let _ = writeln!(
        out,
        "<text x=\"{}\" y=\"{}\" text-anchor=\"middle\" fill=\"{}\" font-size=\"10\" font-weight=\"700\">{}</text></g>",
        fmt_px(pr.center_x()),
        fmt_px(pr.y + 13.5),
        color,
        xml_escape(&pill.pill_label())
    );
}

fn render_boundary_cap(
    out: &mut String,
    boundary: &DynamicBoundaryCap,
    graph: &VizGraph,
    pal: Palette,
) {
    let Some(r) = boundary.rect else {
        return;
    };
    let _ = writeln!(
        out,
        "<g class=\"viz-boundary\" data-boundary-id=\"{}\">",
        xml_escape(&boundary.id)
    );
    // Dashed connector line from parent card bottom to boundary top (no arrowhead).
    if let Some(parent_rect) = graph
        .cards
        .iter()
        .find(|c| c.id == boundary.parent_card_id)
        .and_then(|c| c.rect)
    {
        let x = round_half(r.center_x().clamp(parent_rect.x + 12.0, parent_rect.right() - 12.0));
        let _ = writeln!(
            out,
            "<line x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\" stroke=\"{}\" stroke-width=\"1.2\" stroke-dasharray=\"4 3\"/>",
            fmt_px(x),
            fmt_px(parent_rect.bottom()),
            fmt_px(x),
            fmt_px(r.y),
            pal.accent_primary
        );
    }

    let _ = writeln!(
        out,
        "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"6\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1.2\" stroke-dasharray=\"5 3\"/>",
        fmt_px(r.x),
        fmt_px(r.y),
        fmt_px(r.w),
        fmt_px(r.h),
        pal.bg_hot,
        pal.accent_primary
    );
    let _ = writeln!(
        out,
        "<text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"10\" font-weight=\"700\">Where the graph stops</text>",
        fmt_px(r.x + 10.0),
        fmt_px(r.y + 17.0),
        pal.accent_primary
    );
    let key_str = boundary
        .static_key
        .as_deref()
        .unwrap_or("runtime value");
    let detail = format!("{} · {}", boundary.dispatch_form, key_str);
    let _ = writeln!(
        out,
        "<text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"9.5\">{}</text>",
        fmt_px(r.x + 10.0),
        fmt_px(r.y + 34.0),
        pal.fg_primary,
        xml_escape(&truncate_chars(&detail, 30))
    );
    let cand_str = format!(
        "{}:{} · {} candidate(s)",
        boundary
            .file_path
            .rsplit('/')
            .next()
            .unwrap_or(&boundary.file_path),
        boundary.line,
        boundary.candidates.len()
    );
    let _ = writeln!(
        out,
        "<text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"9.5\">{}</text></g>",
        fmt_px(r.x + 10.0),
        fmt_px(r.y + 52.0),
        pal.fg_muted,
        xml_escape(&truncate_chars(&cand_str, 32))
    );
}

fn arrowhead_polygon(from: Point2D, tip: Point2D) -> String {
    let dx = tip.x - from.x;
    let dy = tip.y - from.y;
    let len = (dx * dx + dy * dy).sqrt();
    let (ux, uy) = if len > 0.001 {
        (dx / len, dy / len)
    } else {
        (1.0, 0.0)
    };
    let size = 7.0f32;
    let half_w = 3.5f32;
    let bx = tip.x - ux * size;
    let by = tip.y - uy * size;
    let px = -uy * half_w;
    let py = ux * half_w;
    format!(
        "{},{} {},{} {},{}",
        fmt_px(tip.x),
        fmt_px(tip.y),
        fmt_px(bx + px),
        fmt_px(by + py),
        fmt_px(bx - px),
        fmt_px(by - py)
    )
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let taken: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() && max_chars > 1 {
        let mut cut: String = taken.chars().take(max_chars - 1).collect();
        cut.push('…');
        cut
    } else {
        taken
    }
}

/// Escape XML text and attribute special characters.
#[must_use]
pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}
