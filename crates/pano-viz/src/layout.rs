//! 6-Stage Deterministic Compound Sugiyama Port-Graph Layout & Anti-Hairball Engine.
//!
//! Guarantees:
//! - Deterministic `0.5px`-snapped coordinates (`round_half`) across macOS/Linux/Windows.
//! - Zero card-vs-card overlap, zero package-vs-package overlap, zero pill-vs-card AABB overlap.
//! - Zero card-interior edge crossings via track-separated gutters and orthogonal package buses.
//! - Hard enforcement of all 6 anti-hairball rules (`<= 18` visible cards, call bundling,
//!   transitive reduction, focus-cone dimming, progressive package fold/expand, diff subtraction).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::ir::{
    BundledCallPill, DEFAULT_VIEWPORT_BUDGET, DiffStatus, EdgeRoute, LayoutRect, Point2D, PortKind,
    PortSide, VizGraph, VizMode, fmt_px, round_half,
};

const HEADER_BAR_HEIGHT: f32 = 44.0;
const CANVAS_MARGIN_X: f32 = 36.0;
const CANVAS_MARGIN_BOTTOM: f32 = 36.0;

const CARD_HEADER_H: f32 = 42.0;
const CARD_PORT_PITCH: f32 = 22.0;
const CARD_FOOTER_H: f32 = 24.0;
const CARD_MIN_W: f32 = 232.0;
const CARD_MAX_W: f32 = 310.0;

const PKG_PAD_X: f32 = 24.0;
const PKG_PAD_TOP: f32 = 46.0;
const PKG_PAD_BOTTOM: f32 = 24.0;
const PKG_INNER_GUTTER: f32 = 18.0;
const PKG_PROXY_W: f32 = 252.0;
const PKG_PROXY_H: f32 = 86.0;

const CARD_GAP_X: f32 = 72.0;
const CARD_GAP_Y: f32 = 28.0;
const MACRO_GAP_X: f32 = 104.0;
const MACRO_GAP_Y: f32 = 96.0;
const SIBLING_PKG_GAP: f32 = 36.0;

const BOUNDARY_W: f32 = 224.0;
const BOUNDARY_H: f32 = 74.0;
const BOUNDARY_GAP_Y: f32 = 14.0;

const PILL_H: f32 = 20.0;
const PILL_PAD_CLEARANCE: f32 = 4.0;
/// Distance between parallel lanes that carry a pill each.
const PILL_LANE: f32 = PILL_H + PILL_PAD_CLEARANCE * 2.0;
/// Distances from a card at which an orthogonal route may turn.
const TURN_OFFSETS: [f32; 5] = [16.0, 24.0, 32.0, 40.0, 48.0];

/// Opacity of a card outside the focus cone. It is a weak dimming, because an overview also has a
/// focus card and all its cards must stay readable (WCAG AA). The edges carry the focus.
pub const UNRELATED_CARD_OPACITY: f32 = 0.85;
/// Opacity of an edge or pill outside the focus cone.
pub const UNRELATED_EDGE_OPACITY: f32 = 0.08;

/// Opacity map produced by Anti-Hairball Rule 4 (Focus-Cone Dimming).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FocusCone {
    pub card_opacity: BTreeMap<String, f32>,
    pub pill_opacity: BTreeMap<String, f32>,
}

impl FocusCone {
    /// Opacity for a given card (`1.0` in focus cone, [`UNRELATED_CARD_OPACITY`] outside).
    #[must_use]
    pub fn card(&self, id: &str) -> f32 {
        self.card_opacity.get(id).copied().unwrap_or(1.0)
    }

    /// Opacity for a given pill (`1.0` incident to focus, [`UNRELATED_EDGE_OPACITY`] outside).
    #[must_use]
    pub fn pill(&self, id: &str) -> f32 {
        self.pill_opacity.get(id).copied().unwrap_or(1.0)
    }
}

/// Compute Focus-Cone Dimming opacities (Rule 4).
///
/// When `focus_card_id` is set, unrelated cards dim to [`UNRELATED_CARD_OPACITY`] and unrelated
/// edges/pills to [`UNRELATED_EDGE_OPACITY`].
/// Cards in `stats.flow_card_ids`, and the edges between them, stay at `1.0`.
#[must_use]
pub fn compute_focus_cone(graph: &VizGraph) -> FocusCone {
    let mut cone = FocusCone::default();
    let Some(focus_id) = graph.focus_card_id.as_deref() else {
        for c in &graph.cards {
            cone.card_opacity.insert(c.id.clone(), 1.0);
        }
        for p in &graph.pills {
            cone.pill_opacity.insert(p.id.clone(), 1.0);
        }
        return cone;
    };

    let mut neighborhood: BTreeSet<&str> = BTreeSet::new();
    neighborhood.insert(focus_id);
    let on_flow: BTreeSet<&str> = graph
        .stats
        .flow_card_ids
        .iter()
        .map(String::as_str)
        .collect();
    neighborhood.extend(&on_flow);

    for pill in &graph.pills {
        if pill.hidden_transitive {
            continue;
        }
        let incident = pill.src_card == focus_id || pill.dst_card == focus_id;
        if incident {
            neighborhood.insert(pill.src_card.as_str());
            neighborhood.insert(pill.dst_card.as_str());
            cone.pill_opacity.insert(pill.id.clone(), 1.0);
        } else if on_flow.contains(pill.src_card.as_str())
            && on_flow.contains(pill.dst_card.as_str())
        {
            cone.pill_opacity.insert(pill.id.clone(), 1.0);
        } else {
            cone.pill_opacity.insert(pill.id.clone(), UNRELATED_EDGE_OPACITY);
        }
    }

    for card in &graph.cards {
        let opacity = if neighborhood.contains(card.id.as_str()) {
            1.0
        } else {
            UNRELATED_CARD_OPACITY
        };
        cone.card_opacity.insert(card.id.clone(), opacity);
    }

    cone
}

/// Toggle a package between expanded and collapsed states while preserving the `<= 18` card budget
/// (Anti-Hairball Rule 5), then re-run deterministic layout.
///
/// Returns `true` if `pkg_id` was found.
pub fn toggle_package(graph: &mut VizGraph, pkg_id: &str) -> bool {
    let Some(idx) = graph.packages.iter().position(|p| p.id == pkg_id) else {
        return false;
    };
    let expanding = graph.packages[idx].collapsed;
    graph.packages[idx].collapsed = !expanding;

    if expanding {
        // Hold the viewport budget by auto-folding distant untouched packages first,
        // without re-collapsing the package the user just expanded.
        enforce_viewport_budget(graph, Some(pkg_id));
    }

    layout_graph(graph);
    true
}

/// Enforce all 6 anti-hairball rules deterministically on `graph` before coordinate assignment.
pub fn enforce_anti_hairball(graph: &mut VizGraph) {
    // Ensure deterministic package card_ids sync if caller populated card.package_id only.
    sync_package_card_membership(graph);

    graph.stats.total_cards_raw = graph.cards.len();

    // Reset transient visibility flags.
    for card in &mut graph.cards {
        card.hidden_by_diff = false;
        card.hidden_by_budget = false;
    }
    for pkg in &mut graph.packages {
        pkg.hidden_unchanged_cards = 0;
    }

    // Rule 2: Automatic parallel call bundling into BundledCallPill (xN).
    bundle_parallel_pills(graph);

    // Rule 6: Diff-first subtraction (collapse unchanged cards outside 1-hop blast).
    apply_diff_subtraction(graph);

    // Rule 1: Hard <= viewport_budget (default 18) visible card cap.
    enforce_viewport_budget(graph, None);

    // Refresh stats after rules 1, 2, 6.
    recompute_visibility_stats(graph);
}

/// Run the complete 6-stage deterministic Compound Sugiyama layout in place.
///
/// Always enforces anti-hairball rules, assigns exact `0.5px`-snapped rects and port anchors,
/// routes edges without card-interior crossings, and places collision-free pill AABBs.
pub fn layout_graph(graph: &mut VizGraph) {
    enforce_anti_hairball(graph);

    // Build quick lookup tables (BTreeMap for determinism).
    let card_index: BTreeMap<String, usize> = graph
        .cards
        .iter()
        .enumerate()
        .map(|(i, c)| (c.id.clone(), i))
        .collect();
    let pkg_index: BTreeMap<String, usize> = graph
        .packages
        .iter()
        .enumerate()
        .map(|(i, p)| (p.id.clone(), i))
        .collect();

    // Stage 1: Weighted cycle removal & Tarjan SCC back-edge marking.
    let back_edges = stage1_mark_back_edges(graph, &card_index, &pkg_index);
    for (idx, pill) in graph.pills.iter_mut().enumerate() {
        pill.is_back_edge = back_edges.contains(&idx);
    }

    // Rule 3: Transitive reduction in Map/Explore mode (after back-edge marking so cycles don't fool it).
    apply_transitive_reduction(graph, &card_index);

    graph.stats.back_edges = graph
        .pills
        .iter()
        .filter(|p| p.is_back_edge && !p.hidden_transitive)
        .count();

    // Stage 2: Compound-aware hierarchical longest-path layering (macro + intra-package).
    let (pkg_ranks, card_local_ranks) = stage2_assign_layers(graph, &card_index, &pkg_index);
    for (i, pkg) in graph.packages.iter_mut().enumerate() {
        pkg.layer_rank = *pkg_ranks.get(&i).unwrap_or(&0);
    }

    // Stage 3: Port-aware crossing minimization (k = 4 barycenter + port-slot sweeps).
    let (macro_layers, intra_layers) = stage3_minimize_crossings(
        graph,
        &card_index,
        &pkg_index,
        &pkg_ranks,
        &card_local_ranks,
    );

    // Reserve top headroom for back-edge arcs so all coordinates stay strictly positive.
    let active_back_edges = count_visible_back_edges(graph, &card_index, &pkg_index);
    let top_headroom = HEADER_BAR_HEIGHT + 28.0 + (active_back_edges as f32) * PILL_LANE;

    // Stage 4: Pure arithmetic card sizing, Brandes-Kopf median alignment, skyline package packing (0.5px).
    stage4_size_and_pack(
        graph,
        &card_index,
        &pkg_index,
        &macro_layers,
        &intra_layers,
        top_headroom,
    );

    // Stage 5: Track-separated inter-layer routing, package-gutter routing, and AABB pill placement.
    stage5_route_and_place_pills(graph, &card_index, &pkg_index, &pkg_ranks, top_headroom);

    // Stage 6: Final deterministic canvas bounds and visibility stats.
    finalize_canvas_bounds(graph);
    recompute_visibility_stats(graph);
}

fn sync_package_card_membership(graph: &mut VizGraph) {
    let mut cards_by_pkg: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for card in &graph.cards {
        cards_by_pkg
            .entry(card.package_id.clone())
            .or_default()
            .push(card.id.clone());
    }
    for pkg in &mut graph.packages {
        if let Some(ids) = cards_by_pkg.get(&pkg.id) {
            // Preserve existing order where valid, append any missing cards deterministically.
            let mut seen: BTreeSet<String> = BTreeSet::new();
            let mut merged = Vec::with_capacity(ids.len());
            let valid: BTreeSet<&String> = ids.iter().collect();
            for existing in &pkg.card_ids {
                if valid.contains(existing) && seen.insert(existing.clone()) {
                    merged.push(existing.clone());
                }
            }
            for id in ids {
                if seen.insert(id.clone()) {
                    merged.push(id.clone());
                }
            }
            pkg.card_ids = merged;
        }
    }
}

fn bundle_parallel_pills(graph: &mut VizGraph) {
    let raw_edge_sum: usize = graph
        .pills
        .iter()
        .map(|p| (p.edge_count.max(1) as usize).max(p.edges.len()))
        .sum();
    graph.stats.raw_edges = raw_edge_sum;

    // Group by (src_card, dst_card, port_kind) in deterministic BTreeMap order.
    let mut grouped: BTreeMap<(String, String, PortKind), BundledCallPill> = BTreeMap::new();
    for mut pill in std::mem::take(&mut graph.pills) {
        pill.edge_count = pill.edge_count.max(1).max(pill.edges.len() as u32);
        let key = (
            pill.src_card.clone(),
            pill.dst_card.clone(),
            pill.port_kind,
        );
        if let Some(existing) = grouped.get_mut(&key) {
            existing.edge_count = existing.edge_count.saturating_add(pill.edge_count);
            existing.confidence_min = existing.confidence_min.min(pill.confidence_min);
            existing.diff_status = existing.diff_status.worst(pill.diff_status);
            existing.observed |= pill.observed;
            if existing.synthesized_by.is_none() {
                existing.synthesized_by = pill.synthesized_by;
            }
            existing.edges.extend(pill.edges);
            let conditional_count = existing.edges.iter().filter(|e| e.guard.is_some()).count();
            if conditional_count > 0 {
                existing.guard_summary = Some(format!(
                    "{} ways · {} conditional",
                    existing.edge_count, conditional_count
                ));
            } else if existing.guard_summary.is_none() {
                existing.guard_summary = pill.guard_summary;
            }
        } else {
            grouped.insert(key, pill);
        }
    }

    let mut bundled: Vec<BundledCallPill> = grouped.into_values().collect();
    bundled.sort_by(|a, b| {
        (
            &a.src_card,
            &a.dst_card,
            a.port_kind,
            &a.id,
        )
            .cmp(&(&b.src_card, &b.dst_card, b.port_kind, &b.id))
    });
    graph.stats.bundled_pills = bundled.len();
    graph.pills = bundled;
}

fn apply_diff_subtraction(graph: &mut VizGraph) {
    if !graph.diff_only {
        graph.stats.hidden_unchanged_count = 0;
        return;
    }

    let mut hot_cards: BTreeSet<String> = BTreeSet::new();
    for card in &graph.cards {
        if card.diff_status.is_changed() {
            hot_cards.insert(card.id.clone());
        }
    }
    for pill in &graph.pills {
        if pill.diff_status.is_changed() {
            hot_cards.insert(pill.src_card.clone());
            hot_cards.insert(pill.dst_card.clone());
        }
    }
    if let Some(focus) = &graph.focus_card_id {
        hot_cards.insert(focus.clone());
    }

    // Include 1-hop blast neighborhood around hot cards.
    let mut keep_cards = hot_cards.clone();
    for pill in &graph.pills {
        if hot_cards.contains(&pill.src_card) {
            keep_cards.insert(pill.dst_card.clone());
        }
        if hot_cards.contains(&pill.dst_card) {
            keep_cards.insert(pill.src_card.clone());
        }
    }

    let mut hidden_per_pkg: BTreeMap<String, u32> = BTreeMap::new();
    let mut kept_per_pkg: BTreeMap<String, u32> = BTreeMap::new();
    let mut hidden_total = 0usize;

    for card in &mut graph.cards {
        if !keep_cards.contains(&card.id) {
            card.hidden_by_diff = true;
            *hidden_per_pkg.entry(card.package_id.clone()).or_default() += 1;
            hidden_total += 1;
        } else {
            *kept_per_pkg.entry(card.package_id.clone()).or_default() += 1;
        }
    }

    for pkg in &mut graph.packages {
        pkg.hidden_unchanged_cards = hidden_per_pkg.get(&pkg.id).copied().unwrap_or(0);
        let kept = kept_per_pkg.get(&pkg.id).copied().unwrap_or(0);
        if kept == 0 && pkg.hidden_unchanged_cards > 0 {
            pkg.collapsed = true;
        } else if kept > 0 && pkg.diff_status.is_changed() {
            pkg.collapsed = false;
        }
    }

    graph.stats.hidden_unchanged_count = hidden_total;
}

fn enforce_viewport_budget(graph: &mut VizGraph, pinned_pkg: Option<&str>) {
    let budget = if graph.viewport_budget == 0 {
        DEFAULT_VIEWPORT_BUDGET
    } else {
        graph.viewport_budget.min(DEFAULT_VIEWPORT_BUDGET)
    };
    graph.viewport_budget = budget;

    let focus_pkg: Option<String> = graph.focus_card_id.as_deref().and_then(|fid| {
        graph
            .cards
            .iter()
            .find(|c| c.id == fid)
            .map(|c| c.package_id.clone())
    });

    // Helper: count active cards in expanded packages.
    let active_in_expanded = |g: &VizGraph| -> usize {
        let expanded: BTreeSet<&str> = g
            .packages
            .iter()
            .filter(|p| !p.collapsed)
            .map(|p| p.id.as_str())
            .collect();
        g.cards
            .iter()
            .filter(|c| c.is_active() && expanded.contains(c.package_id.as_str()))
            .count()
    };

    // Collapse lowest-relevance expanded packages until visible cards <= budget.
    while active_in_expanded(graph) > budget {
        let mut candidates: Vec<(u8, u8, i64, u32, usize, String)> = Vec::new();
        for (idx, pkg) in graph.packages.iter().enumerate() {
            if pkg.collapsed {
                continue;
            }
            if pinned_pkg == Some(pkg.id.as_str()) {
                continue;
            }
            let active_cards: Vec<&crate::ir::ComponentCard> = graph
                .cards
                .iter()
                .filter(|c| c.package_id == pkg.id && c.is_active())
                .collect();
            if active_cards.is_empty() {
                continue;
            }
            let is_focus_pkg = u8::from(focus_pkg.as_deref() == Some(pkg.id.as_str()));
            let max_diff = active_cards
                .iter()
                .map(|c| c.diff_status.severity())
                .max()
                .unwrap_or(0)
                .max(pkg.diff_status.severity());
            let rel_milli: i64 = active_cards
                .iter()
                .map(|c| (c.relevance * 1000.0).round() as i64)
                .sum();
            candidates.push((
                is_focus_pkg,
                max_diff,
                rel_milli,
                pkg.direct_dependents_r,
                idx,
                pkg.id.clone(),
            ));
        }

        if candidates.is_empty() {
            break;
        }
        // Lowest relevance / untouched / non-focus collapses first; deterministic tie-break by id.
        candidates.sort_by(|a, b| {
            (a.0, a.1, a.2, a.3, &a.5).cmp(&(b.0, b.1, b.2, b.3, &b.5))
        });
        let fold_idx = candidates[0].4;
        graph.packages[fold_idx].collapsed = true;
    }

    // If a single expanded package still exceeds budget on its own, hide its lowest-relevance cards.
    if active_in_expanded(graph) > budget {
        let expanded: BTreeSet<String> = graph
            .packages
            .iter()
            .filter(|p| !p.collapsed)
            .map(|p| p.id.clone())
            .collect();
        let mut active_indices: Vec<usize> = graph
            .cards
            .iter()
            .enumerate()
            .filter(|(_, c)| c.is_active() && expanded.contains(&c.package_id))
            .map(|(i, _)| i)
            .collect();

        // Sort highest priority first so we keep the top `budget` cards.
        active_indices.sort_by(|&a, &b| {
            let ca = &graph.cards[a];
            let cb = &graph.cards[b];
            let fa = u8::from(graph.focus_card_id.as_deref() == Some(ca.id.as_str()));
            let fb = u8::from(graph.focus_card_id.as_deref() == Some(cb.id.as_str()));
            let key_a = (
                fb,
                cb.diff_status.severity(),
                (cb.relevance * 1000.0).round() as i64,
                cb.fan_in + cb.fan_out,
                &ca.id,
            );
            let key_b = (
                fa,
                ca.diff_status.severity(),
                (ca.relevance * 1000.0).round() as i64,
                ca.fan_in + ca.fan_out,
                &cb.id,
            );
            key_a.cmp(&key_b)
        });

        for &drop_idx in active_indices.iter().skip(budget) {
            graph.cards[drop_idx].hidden_by_budget = true;
        }
    }
}

fn recompute_visibility_stats(graph: &mut VizGraph) {
    let expanded: BTreeSet<&str> = graph
        .packages
        .iter()
        .filter(|p| !p.collapsed)
        .map(|p| p.id.as_str())
        .collect();
    let visible_cards = graph
        .cards
        .iter()
        .filter(|c| c.is_active() && expanded.contains(c.package_id.as_str()))
        .count();
    let folded_packages = graph.packages.iter().filter(|p| p.collapsed).count();
    let folded_cards = graph.cards.len().saturating_sub(visible_cards);
    graph.stats.visible_cards = visible_cards;
    graph.stats.folded_cards = folded_cards;
    graph.stats.folded_packages = folded_packages;
}

/// Stage 1: Weighted 2-cycle breaking + Tarjan SCC + deterministic Eades-Lin-Smyth feedback arc marking.
fn stage1_mark_back_edges(
    graph: &VizGraph,
    card_index: &BTreeMap<String, usize>,
    pkg_index: &BTreeMap<String, usize>,
) -> BTreeSet<usize> {
    let mut back_pills: BTreeSet<usize> = BTreeSet::new();

    // 1A: Macro package graph G_pkg.
    let mut pkg_edges: BTreeMap<(usize, usize), u32> = BTreeMap::new();
    for pill in &graph.pills {
        let (Some(&su), Some(&sv)) = (card_index.get(&pill.src_card), card_index.get(&pill.dst_card))
        else {
            continue;
        };
        let (Some(&pu), Some(&pv)) = (
            pkg_index.get(&graph.cards[su].package_id),
            pkg_index.get(&graph.cards[sv].package_id),
        ) else {
            continue;
        };
        if pu != pv {
            *pkg_edges.entry((pu, pv)).or_default() += pill.edge_count.max(1);
        }
    }

    let pkg_names: Vec<String> = graph.packages.iter().map(|p| p.id.clone()).collect();
    let macro_back_pairs = find_feedback_arcs(graph.packages.len(), &pkg_edges, &pkg_names);

    // 1B: Intra-package card graphs G_intra.
    let mut intra_back_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (pidx, pkg) in graph.packages.iter().enumerate() {
        let local_cards: Vec<usize> = graph
            .cards
            .iter()
            .enumerate()
            .filter(|(_, c)| c.package_id == pkg.id && c.is_active())
            .map(|(i, _)| i)
            .collect();
        if local_cards.len() < 2 {
            continue;
        }
        let local_pos: BTreeMap<usize, usize> = local_cards
            .iter()
            .enumerate()
            .map(|(pos, &global)| (global, pos))
            .collect();
        let mut local_edges: BTreeMap<(usize, usize), u32> = BTreeMap::new();
        for pill in &graph.pills {
            let (Some(&su), Some(&sv)) =
                (card_index.get(&pill.src_card), card_index.get(&pill.dst_card))
            else {
                continue;
            };
            if graph.cards[su].package_id == pkg.id
                && graph.cards[sv].package_id == pkg.id
                && su != sv
            {
                if let (Some(&lu), Some(&lv)) = (local_pos.get(&su), local_pos.get(&sv)) {
                    *local_edges.entry((lu, lv)).or_default() += pill.edge_count.max(1);
                }
            }
        }
        let names: Vec<String> = local_cards
            .iter()
            .map(|&gi| graph.cards[gi].id.clone())
            .collect();
        let _ = pidx;
        for (lu, lv) in find_feedback_arcs(local_cards.len(), &local_edges, &names) {
            intra_back_pairs.insert((local_cards[lu], local_cards[lv]));
        }
    }

    for (idx, pill) in graph.pills.iter().enumerate() {
        let (Some(&su), Some(&sv)) = (card_index.get(&pill.src_card), card_index.get(&pill.dst_card))
        else {
            continue;
        };
        if su == sv {
            back_pills.insert(idx);
            continue;
        }
        let (Some(&pu), Some(&pv)) = (
            pkg_index.get(&graph.cards[su].package_id),
            pkg_index.get(&graph.cards[sv].package_id),
        ) else {
            continue;
        };
        if pu != pv {
            if macro_back_pairs.contains(&(pu, pv)) {
                back_pills.insert(idx);
            }
        } else if intra_back_pairs.contains(&(su, sv)) {
            back_pills.insert(idx);
        }
    }

    back_pills
}

/// Deterministic weighted 2-cycle breaker + Tarjan SCC + Eades-Lin-Smyth feedback arc finder.
fn find_feedback_arcs(
    node_count: usize,
    weighted_edges: &BTreeMap<(usize, usize), u32>,
    node_names: &[String],
) -> BTreeSet<(usize, usize)> {
    let mut back_arcs: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut remaining: BTreeMap<(usize, usize), u32> = weighted_edges.clone();

    // 1. Break 2-cycles by keeping heavier edge forward (tie-break: lexicographically earlier source).
    let keys: Vec<(usize, usize)> = remaining.keys().copied().collect();
    for (u, v) in keys {
        if u < v && remaining.contains_key(&(u, v)) && remaining.contains_key(&(v, u)) {
            let w_uv = remaining[&(u, v)];
            let w_vu = remaining[&(v, u)];
            let drop_vu = if w_uv != w_vu {
                w_uv > w_vu
            } else {
                node_names[u] <= node_names[v]
            };
            if drop_vu {
                remaining.remove(&(v, u));
                back_arcs.insert((v, u));
            } else {
                remaining.remove(&(u, v));
                back_arcs.insert((u, v));
            }
        }
    }

    // 2. Tarjan SCC on remaining directed edges.
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); node_count];
    for &(u, v) in remaining.keys() {
        adj[u].push(v);
    }
    let sccs = tarjan_scc(node_count, &adj);

    // 3. For each nontrivial SCC, apply deterministic Eades-Lin-Smyth greedy linear arrangement.
    for scc in sccs {
        if scc.len() <= 1 {
            continue;
        }
        let mut active: BTreeSet<usize> = scc.into_iter().collect();
        let mut left: Vec<usize> = Vec::new();
        let mut right: Vec<usize> = Vec::new();

        while !active.is_empty() {
            // Drain sinks (out-degree 0 in active).
            let mut progressed = true;
            while progressed {
                progressed = false;
                let sinks: Vec<usize> = active
                    .iter()
                    .copied()
                    .filter(|&u| {
                        !active
                            .iter()
                            .any(|&v| v != u && remaining.contains_key(&(u, v)))
                    })
                    .collect();
                for s in sinks {
                    active.remove(&s);
                    right.push(s);
                    progressed = true;
                }
            }

            // Drain sources (in-degree 0 in active).
            progressed = true;
            while progressed {
                progressed = false;
                let sources: Vec<usize> = active
                    .iter()
                    .copied()
                    .filter(|&v| {
                        !active
                            .iter()
                            .any(|&u| u != v && remaining.contains_key(&(u, v)))
                    })
                    .collect();
                for s in sources {
                    active.remove(&s);
                    left.push(s);
                    progressed = true;
                }
            }

            if active.is_empty() {
                break;
            }

            // Pick vertex maximizing (out_weight - in_weight), tie-break by lexicographic name.
            let mut best: Option<(i64, &str, usize)> = None;
            for &u in &active {
                let out_w: i64 = active
                    .iter()
                    .filter_map(|&v| remaining.get(&(u, v)).map(|&w| i64::from(w)))
                    .sum();
                let in_w: i64 = active
                    .iter()
                    .filter_map(|&v| remaining.get(&(v, u)).map(|&w| i64::from(w)))
                    .sum();
                let delta = out_w - in_w;
                let name = node_names[u].as_str();
                match best {
                    None => best = Some((delta, name, u)),
                    Some((bd, bn, _)) if delta > bd || (delta == bd && name < bn) => {
                        best = Some((delta, name, u));
                    }
                    _ => {}
                }
            }
            if let Some((_, _, pick)) = best {
                active.remove(&pick);
                left.push(pick);
            }
        }

        right.reverse();
        left.extend(right);
        let pos: BTreeMap<usize, usize> = left.iter().enumerate().map(|(i, &n)| (n, i)).collect();
        for &(u, v) in remaining.keys() {
            if let (Some(&pu), Some(&pv)) = (pos.get(&u), pos.get(&v)) {
                if pu > pv {
                    back_arcs.insert((u, v));
                }
            }
        }
    }

    back_arcs
}

fn tarjan_scc(n: usize, adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    struct State<'a> {
        adj: &'a [Vec<usize>],
        index: usize,
        indices: Vec<Option<usize>>,
        lowlink: Vec<usize>,
        on_stack: Vec<bool>,
        stack: Vec<usize>,
        sccs: Vec<Vec<usize>>,
    }

    fn strongconnect(v: usize, st: &mut State<'_>) {
        st.indices[v] = Some(st.index);
        st.lowlink[v] = st.index;
        st.index += 1;
        st.stack.push(v);
        st.on_stack[v] = true;

        for &w in &st.adj[v] {
            if st.indices[w].is_none() {
                strongconnect(w, st);
                st.lowlink[v] = st.lowlink[v].min(st.lowlink[w]);
            } else if st.on_stack[w] {
                if let Some(iw) = st.indices[w] {
                    st.lowlink[v] = st.lowlink[v].min(iw);
                }
            }
        }

        if Some(st.lowlink[v]) == st.indices[v] {
            let mut scc = Vec::new();
            while let Some(w) = st.stack.pop() {
                st.on_stack[w] = false;
                scc.push(w);
                if w == v {
                    break;
                }
            }
            scc.sort_unstable();
            st.sccs.push(scc);
        }
    }

    let mut st = State {
        adj,
        index: 0,
        indices: vec![None; n],
        lowlink: vec![0; n],
        on_stack: vec![false; n],
        stack: Vec::new(),
        sccs: Vec::new(),
    };
    for v in 0..n {
        if st.indices[v].is_none() {
            strongconnect(v, &mut st);
        }
    }
    st.sccs
}

/// Anti-Hairball Rule 3: Transitive reduction in Map (`Explore`) mode.
/// Never drops `Broken`, `Added`, or `Contract` edges (`Http`/`Rpc`/`Sql`/`Event`).
fn apply_transitive_reduction(graph: &mut VizGraph, card_index: &BTreeMap<String, usize>) {
    for pill in &mut graph.pills {
        pill.hidden_transitive = false;
    }
    graph.stats.hidden_shortcuts_count = 0;

    if graph.mode != VizMode::Explore || graph.show_transitive_shortcuts {
        return;
    }

    // Build forward DAG adjacency among active cards (excluding back-edges).
    let mut adj: BTreeMap<usize, Vec<(usize, usize)>> = BTreeMap::new();
    for (idx, pill) in graph.pills.iter().enumerate() {
        if pill.is_back_edge {
            continue;
        }
        let (Some(&u), Some(&v)) = (card_index.get(&pill.src_card), card_index.get(&pill.dst_card))
        else {
            continue;
        };
        if u != v && graph.cards[u].is_active() && graph.cards[v].is_active() {
            adj.entry(u).or_default().push((v, idx));
        }
    }

    let mut hidden_count = 0usize;
    for (idx, pill) in graph.pills.iter_mut().enumerate() {
        // Never hide Broken, Added, Contract, or Back edges.
        if pill.is_back_edge
            || pill.diff_status == DiffStatus::Broken
            || pill.diff_status == DiffStatus::Added
            || pill.port_kind.is_contract()
        {
            continue;
        }
        let (Some(&u), Some(&v)) = (card_index.get(&pill.src_card), card_index.get(&pill.dst_card))
        else {
            continue;
        };
        if u == v {
            continue;
        }
        // BFS from u to v avoiding direct edge `idx`.
        let mut visited: BTreeSet<usize> = BTreeSet::new();
        let mut queue: VecDeque<(usize, usize)> = VecDeque::new();
        visited.insert(u);
        queue.push_back((u, 0));
        let mut has_alt_path = false;
        while let Some((curr, depth)) = queue.pop_front() {
            if curr == v && depth >= 2 {
                has_alt_path = true;
                break;
            }
            if let Some(neighbors) = adj.get(&curr) {
                for &(next, edge_idx) in neighbors {
                    if edge_idx == idx {
                        continue;
                    }
                    if next == v && depth >= 1 {
                        has_alt_path = true;
                        break;
                    }
                    if visited.insert(next) {
                        queue.push_back((next, depth + 1));
                    }
                }
            }
            if has_alt_path {
                break;
            }
        }
        if has_alt_path {
            pill.hidden_transitive = true;
            hidden_count += 1;
        }
    }
    graph.stats.hidden_shortcuts_count = hidden_count;
}

/// Stage 2: Compound-aware hierarchical longest-path layering (macro packages + intra-package cards).
fn stage2_assign_layers(
    graph: &VizGraph,
    card_index: &BTreeMap<String, usize>,
    pkg_index: &BTreeMap<String, usize>,
) -> (BTreeMap<usize, u16>, BTreeMap<usize, u16>) {
    let n_pkg = graph.packages.len();
    let mut pkg_adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n_pkg];
    let mut pkg_in: Vec<usize> = vec![0; n_pkg];

    for pill in &graph.pills {
        if pill.is_back_edge || pill.hidden_transitive {
            continue;
        }
        let (Some(&su), Some(&sv)) = (card_index.get(&pill.src_card), card_index.get(&pill.dst_card))
        else {
            continue;
        };
        let (Some(&pu), Some(&pv)) = (
            pkg_index.get(&graph.cards[su].package_id),
            pkg_index.get(&graph.cards[sv].package_id),
        ) else {
            continue;
        };
        if pu != pv && pkg_adj[pu].insert(pv) {
            pkg_in[pv] += 1;
        }
    }

    let pkg_ranks_vec = longest_path_ranks(n_pkg, &pkg_adj, &pkg_in, true);
    let pkg_ranks: BTreeMap<usize, u16> = pkg_ranks_vec
        .into_iter()
        .enumerate()
        .map(|(i, r)| (i, r as u16))
        .collect();

    // Intra-package local ranks for each expanded package.
    let mut card_local_ranks: BTreeMap<usize, u16> = BTreeMap::new();
    for (pidx, pkg) in graph.packages.iter().enumerate() {
        let local_cards: Vec<usize> = graph
            .cards
            .iter()
            .enumerate()
            .filter(|(_, c)| c.package_id == pkg.id && c.is_active())
            .map(|(i, _)| i)
            .collect();
        if local_cards.is_empty() {
            continue;
        }
        let local_pos: BTreeMap<usize, usize> = local_cards
            .iter()
            .enumerate()
            .map(|(pos, &gi)| (gi, pos))
            .collect();
        let m = local_cards.len();
        let mut local_adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); m];
        let mut local_in: Vec<usize> = vec![0; m];

        for pill in &graph.pills {
            if pill.is_back_edge || pill.hidden_transitive {
                continue;
            }
            let (Some(&su), Some(&sv)) =
                (card_index.get(&pill.src_card), card_index.get(&pill.dst_card))
            else {
                continue;
            };
            if let (Some(&lu), Some(&lv)) = (local_pos.get(&su), local_pos.get(&sv)) {
                if lu != lv && local_adj[lu].insert(lv) {
                    local_in[lv] += 1;
                }
            }
        }

        let mut local_ranks = longest_path_ranks(m, &local_adj, &local_in, false);

        // Pull cards receiving edges from earlier packages toward rank 0;
        // push sink cards sending edges to later packages toward max local rank.
        let max_local = local_ranks.iter().copied().max().unwrap_or(0);
        if max_local > 0 {
            let my_pkg_rank = pkg_ranks[&pidx];
            for (pos, &gi) in local_cards.iter().enumerate() {
                let has_internal_out = !local_adj[pos].is_empty();
                let has_internal_in = local_in[pos] > 0;
                if !has_internal_out && has_internal_in {
                    let exits_downstream = graph.pills.iter().any(|p| {
                        !p.is_back_edge
                            && !p.hidden_transitive
                            && p.src_card == graph.cards[gi].id
                            && card_index
                                .get(&p.dst_card)
                                .and_then(|&d| pkg_index.get(&graph.cards[d].package_id))
                                .is_some_and(|&dp| pkg_ranks[&dp] > my_pkg_rank)
                    });
                    if exits_downstream {
                        local_ranks[pos] = max_local;
                    }
                }
            }
        }

        for (pos, &gi) in local_cards.iter().enumerate() {
            card_local_ranks.insert(gi, local_ranks[pos] as u16);
        }
    }

    (pkg_ranks, card_local_ranks)
}

fn longest_path_ranks(
    n: usize,
    adj: &[BTreeSet<usize>],
    in_deg_orig: &[usize],
    slack_compact_sources: bool,
) -> Vec<usize> {
    let mut in_deg = in_deg_orig.to_vec();
    let mut ready: BTreeSet<usize> = (0..n).filter(|&i| in_deg[i] == 0).collect();
    let mut rank = vec![0usize; n];
    let mut visited = 0usize;

    while let Some(u) = ready.pop_first() {
        visited += 1;
        for &v in &adj[u] {
            if rank[v] < rank[u] + 1 {
                rank[v] = rank[u] + 1;
            }
            in_deg[v] = in_deg[v].saturating_sub(1);
            if in_deg[v] == 0 {
                ready.insert(v);
            }
        }
    }

    // Defensive fallback if any unvisited cycle node remained.
    if visited < n {
        for i in 0..n {
            if in_deg[i] > 0 {
                for &v in &adj[i] {
                    if rank[v] <= rank[i] {
                        rank[v] = rank[i] + 1;
                    }
                }
            }
        }
    }

    // Optional slack compaction for pure leaf-source utilities with rank 0 pointing only to >=2.
    if slack_compact_sources {
        for u in 0..n {
            if in_deg_orig[u] == 0 && !adj[u].is_empty() {
                if let Some(min_target) = adj[u].iter().map(|&v| rank[v]).min() {
                    if min_target >= 2 && adj[u].len() == 1 {
                        rank[u] = min_target - 1;
                    }
                }
            }
        }
    }

    rank
}

type LayerOrder = Vec<Vec<usize>>;
type IntraLayerOrders = BTreeMap<usize, LayerOrder>;

/// Stage 3: Port-aware crossing minimization (`k = 4` barycenter + port-slot sweeps).
fn stage3_minimize_crossings(
    graph: &mut VizGraph,
    card_index: &BTreeMap<String, usize>,
    pkg_index: &BTreeMap<String, usize>,
    pkg_ranks: &BTreeMap<usize, u16>,
    card_local_ranks: &BTreeMap<usize, u16>,
) -> (LayerOrder, IntraLayerOrders) {
    let max_macro_rank = pkg_ranks.values().copied().max().unwrap_or(0) as usize;
    let mut macro_layers: Vec<Vec<usize>> = vec![Vec::new(); max_macro_rank + 1];
    for i in 0..graph.packages.len() {
        let r = *pkg_ranks.get(&i).unwrap_or(&0) as usize;
        macro_layers[r].push(i);
    }
    for layer in &mut macro_layers {
        layer.sort_by(|&a, &b| graph.packages[a].id.cmp(&graph.packages[b].id));
    }

    // Build macro neighbor lists.
    let mut macro_out: BTreeMap<usize, Vec<(usize, f32)>> = BTreeMap::new();
    let mut macro_in: BTreeMap<usize, Vec<(usize, f32)>> = BTreeMap::new();
    for pill in &graph.pills {
        if pill.is_back_edge || pill.hidden_transitive {
            continue;
        }
        let (Some(&su), Some(&sv)) = (card_index.get(&pill.src_card), card_index.get(&pill.dst_card))
        else {
            continue;
        };
        let (Some(&pu), Some(&pv)) = (
            pkg_index.get(&graph.cards[su].package_id),
            pkg_index.get(&graph.cards[sv].package_id),
        ) else {
            continue;
        };
        if pu != pv {
            let w = pill.edge_count.max(1) as f32;
            macro_out.entry(pu).or_default().push((pv, w));
            macro_in.entry(pv).or_default().push((pu, w));
        }
    }

    // k = 4 alternating forward/backward barycenter sweeps on macro layers.
    for _sweep in 0..4 {
        for r in 1..macro_layers.len() {
            let prev_pos = index_map(&macro_layers[r - 1]);
            sort_layer_by_barycenter(
                &mut macro_layers[r],
                &prev_pos,
                &macro_in,
                |idx| graph.packages[idx].id.as_str(),
            );
        }
        for r in (0..macro_layers.len().saturating_sub(1)).rev() {
            let next_pos = index_map(&macro_layers[r + 1]);
            sort_layer_by_barycenter(
                &mut macro_layers[r],
                &next_pos,
                &macro_out,
                |idx| graph.packages[idx].id.as_str(),
            );
        }
    }

    // Intra-package layers & k = 4 sweeps.
    let mut intra_layers: BTreeMap<usize, Vec<Vec<usize>>> = BTreeMap::new();
    let mut card_out: BTreeMap<usize, Vec<(usize, f32)>> = BTreeMap::new();
    let mut card_in: BTreeMap<usize, Vec<(usize, f32)>> = BTreeMap::new();
    for pill in &graph.pills {
        if pill.is_back_edge || pill.hidden_transitive {
            continue;
        }
        let (Some(&su), Some(&sv)) = (card_index.get(&pill.src_card), card_index.get(&pill.dst_card))
        else {
            continue;
        };
        if su != sv {
            let w = pill.edge_count.max(1) as f32;
            card_out.entry(su).or_default().push((sv, w));
            card_in.entry(sv).or_default().push((su, w));
        }
    }

    for (pidx, pkg) in graph.packages.iter().enumerate() {
        let local_cards: Vec<usize> = graph
            .cards
            .iter()
            .enumerate()
            .filter(|(_, c)| c.package_id == pkg.id && c.is_active())
            .map(|(i, _)| i)
            .collect();
        if local_cards.is_empty() {
            intra_layers.insert(pidx, Vec::new());
            continue;
        }
        let max_r = local_cards
            .iter()
            .map(|gi| *card_local_ranks.get(gi).unwrap_or(&0) as usize)
            .max()
            .unwrap_or(0);
        let mut layers: Vec<Vec<usize>> = vec![Vec::new(); max_r + 1];
        for gi in local_cards {
            let r = *card_local_ranks.get(&gi).unwrap_or(&0) as usize;
            layers[r].push(gi);
        }
        for layer in &mut layers {
            layer.sort_by(|&a, &b| {
                (
                    &graph.cards[a].file_path,
                    graph.cards[a].line_start,
                    &graph.cards[a].id,
                )
                    .cmp(&(
                        &graph.cards[b].file_path,
                        graph.cards[b].line_start,
                        &graph.cards[b].id,
                    ))
            });
        }
        for _sweep in 0..4 {
            for r in 1..layers.len() {
                let prev_pos = index_map(&layers[r - 1]);
                sort_layer_by_barycenter(&mut layers[r], &prev_pos, &card_in, |idx| {
                    graph.cards[idx].id.as_str()
                });
            }
            for r in (0..layers.len().saturating_sub(1)).rev() {
                let next_pos = index_map(&layers[r + 1]);
                sort_layer_by_barycenter(&mut layers[r], &next_pos, &card_out, |idx| {
                    graph.cards[idx].id.as_str()
                });
            }
        }
        intra_layers.insert(pidx, layers);
    }

    // Port-slot sorting: sort each card's In/Out ports by opposing card's (macro_layer, order),
    // with stable source-line tie-break.
    let mut pkg_order_in_layer: BTreeMap<usize, usize> = BTreeMap::new();
    for layer in &macro_layers {
        for (pos, &pidx) in layer.iter().enumerate() {
            pkg_order_in_layer.insert(pidx, pos);
        }
    }
    let mut card_order_in_pkg: BTreeMap<usize, usize> = BTreeMap::new();
    for layers in intra_layers.values() {
        for layer in layers {
            for (pos, &gi) in layer.iter().enumerate() {
                card_order_in_pkg.insert(gi, pos);
            }
        }
    }

    // Precompute opposing coordinate hint per (card_id, port_id, side).
    let mut port_target_hint: BTreeMap<(String, String, PortSide), (u16, usize, usize)> =
        BTreeMap::new();
    for pill in &graph.pills {
        if let (Some(&su), Some(&sv)) =
            (card_index.get(&pill.src_card), card_index.get(&pill.dst_card))
        {
            let pu = pkg_index[&graph.cards[su].package_id];
            let pv = pkg_index[&graph.cards[sv].package_id];
            let dst_hint = (
                *pkg_ranks.get(&pv).unwrap_or(&0),
                *pkg_order_in_layer.get(&pv).unwrap_or(&0),
                *card_order_in_pkg.get(&sv).unwrap_or(&0),
            );
            let src_hint = (
                *pkg_ranks.get(&pu).unwrap_or(&0),
                *pkg_order_in_layer.get(&pu).unwrap_or(&0),
                *card_order_in_pkg.get(&su).unwrap_or(&0),
            );
            port_target_hint
                .entry((pill.src_card.clone(), pill.src_port.clone(), PortSide::Out))
                .or_insert(dst_hint);
            port_target_hint
                .entry((pill.dst_card.clone(), pill.dst_port.clone(), PortSide::In))
                .or_insert(src_hint);
        }
    }

    for card in &mut graph.cards {
        let cid = card.id.clone();
        card.ports.sort_by(|a, b| {
            let side_ord = a.side.cmp(&b.side);
            if side_ord != std::cmp::Ordering::Equal {
                return side_ord;
            }
            let ha = port_target_hint
                .get(&(cid.clone(), a.id.clone(), a.side))
                .copied()
                .unwrap_or((u16::MAX, usize::MAX, usize::MAX));
            let hb = port_target_hint
                .get(&(cid.clone(), b.id.clone(), b.side))
                .copied()
                .unwrap_or((u16::MAX, usize::MAX, usize::MAX));
            (ha, a.line, &a.id).cmp(&(hb, b.line, &b.id))
        });
    }

    (macro_layers, intra_layers)
}

fn index_map(layer: &[usize]) -> BTreeMap<usize, usize> {
    layer
        .iter()
        .enumerate()
        .map(|(pos, &id)| (id, pos))
        .collect()
}

fn sort_layer_by_barycenter<'a, F>(
    layer: &mut [usize],
    ref_pos: &BTreeMap<usize, usize>,
    neighbors: &BTreeMap<usize, Vec<(usize, f32)>>,
    id_fn: F,
) where
    F: Fn(usize) -> &'a str,
{
    let orig_pos = index_map(layer);
    let mut scores: BTreeMap<usize, i64> = BTreeMap::new();
    for &node in layer.iter() {
        let mut sum_w = 0.0f32;
        let mut sum_pos = 0.0f32;
        if let Some(nbrs) = neighbors.get(&node) {
            for &(nbr, w) in nbrs {
                if let Some(&pos) = ref_pos.get(&nbr) {
                    sum_w += w;
                    sum_pos += (pos as f32) * w;
                }
            }
        }
        let bc = if sum_w > 0.0 {
            sum_pos / sum_w
        } else {
            orig_pos[&node] as f32
        };
        scores.insert(node, (bc * 1000.0).round() as i64);
    }

    layer.sort_by(|&a, &b| (scores[&a], id_fn(a)).cmp(&(scores[&b], id_fn(b))));
}

fn count_visible_back_edges(
    graph: &VizGraph,
    card_index: &BTreeMap<String, usize>,
    pkg_index: &BTreeMap<String, usize>,
) -> usize {
    graph
        .pills
        .iter()
        .filter(|p| {
            p.is_back_edge
                && !p.hidden_transitive
                && card_index.contains_key(&p.src_card)
                && card_index.contains_key(&p.dst_card)
                && pkg_index.contains_key(&graph.cards[card_index[&p.src_card]].package_id)
                && pkg_index.contains_key(&graph.cards[card_index[&p.dst_card]].package_id)
        })
        .count()
}

/// Pure arithmetic card sizing (Stage 4 formula):
/// `w = clamp(max_chars * 7.2 + 56, 232, 310)`, `h = 42 + max(in, out) * 22 + 24`.
#[must_use]
pub fn compute_card_size(card: &crate::ir::ComponentCard) -> (f32, f32) {
    let mut max_chars = card.title.chars().count();
    for p in &card.ports {
        max_chars = max_chars.max(p.label.chars().count() + 5);
    }
    let in_count = card.ports.iter().filter(|p| p.side == PortSide::In).count();
    let out_count = card
        .ports
        .iter()
        .filter(|p| p.side == PortSide::Out)
        .count();
    let w = round_half((max_chars as f32 * 7.2 + 56.0).clamp(CARD_MIN_W, CARD_MAX_W));
    let h = round_half(CARD_HEADER_H + (in_count.max(out_count) as f32) * CARD_PORT_PITCH + CARD_FOOTER_H);
    (w, h)
}

/// Stage 4: Arithmetic card sizing, constrained alignment, and skyline package packing (`0.5px`).
fn stage4_size_and_pack(
    graph: &mut VizGraph,
    card_index: &BTreeMap<String, usize>,
    pkg_index: &BTreeMap<String, usize>,
    macro_layers: &[Vec<usize>],
    intra_layers: &BTreeMap<usize, Vec<Vec<usize>>>,
    top_headroom: f32,
) {
    // Map boundaries by parent card.
    let mut boundaries_by_card: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (bi, b) in graph.boundaries.iter().enumerate() {
        boundaries_by_card
            .entry(b.parent_card_id.clone())
            .or_default()
            .push(bi);
    }

    // A pill sits on its edge, so the space between columns must hold the widest one.
    let widest_pill = graph
        .pills
        .iter()
        .filter(|p| !p.hidden_transitive)
        .map(pill_width)
        .fold(0.0, f32::max);
    let card_gap_x = CARD_GAP_X.max(widest_pill + PILL_PAD_CLEARANCE * 4.0);

    // Step 4A: Compute local layout inside each package relative to (0, 0).
    let mut pkg_local_sizes: Vec<(f32, f32)> = vec![(PKG_PROXY_W, PKG_PROXY_H); graph.packages.len()];
    let mut card_local_rects: BTreeMap<usize, LayoutRect> = BTreeMap::new();
    let mut boundary_local_rects: BTreeMap<usize, LayoutRect> = BTreeMap::new();

    // Precompute intra-package predecessors for simplified Brandes-Kopf median alignment.
    let mut card_preds: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for pill in &graph.pills {
        if pill.is_back_edge || pill.hidden_transitive {
            continue;
        }
        if let (Some(&u), Some(&v)) = (card_index.get(&pill.src_card), card_index.get(&pill.dst_card))
        {
            if u != v && graph.cards[u].package_id == graph.cards[v].package_id {
                card_preds.entry(v).or_default().push(u);
            }
        }
    }

    for (pidx, pkg) in graph.packages.iter().enumerate() {
        if pkg.collapsed {
            pkg_local_sizes[pidx] = (PKG_PROXY_W, PKG_PROXY_H);
            continue;
        }
        let layers = intra_layers.get(&pidx).map(Vec::as_slice).unwrap_or(&[]);
        let has_active_cards = layers.iter().any(|l| !l.is_empty());
        if !has_active_cards {
            pkg_local_sizes[pidx] = (PKG_PROXY_W, PKG_PROXY_H);
            continue;
        }

        // Lay out intra-package columns left-to-right; cards in each column stack top-to-bottom.
        let mut cursor_x = PKG_PAD_X;
        let mut max_bottom = PKG_PAD_TOP;
        let mut max_right = PKG_PAD_X;

        for layer in layers {
            if layer.is_empty() {
                continue;
            }
            let mut col_w = 0.0f32;
            let mut cursor_y = PKG_PAD_TOP;

            for &gi in layer {
                let (cw, ch) = compute_card_size(&graph.cards[gi]);
                col_w = col_w.max(cw);

                // Simplified Brandes-Kopf median alignment toward predecessors' Y.
                let mut target_y = cursor_y;
                if let Some(preds) = card_preds.get(&gi) {
                    let mut pred_ys: Vec<f32> = preds
                        .iter()
                        .filter_map(|p| card_local_rects.get(p).map(|r| r.y))
                        .collect();
                    if !pred_ys.is_empty() {
                        pred_ys.sort_by(|a, b| a.total_cmp(b));
                        let median = pred_ys[pred_ys.len() / 2];
                        if median > target_y {
                            target_y = round_half(median);
                        }
                    }
                }

                let crect = LayoutRect::snapped(cursor_x, target_y, cw, ch);
                card_local_rects.insert(gi, crect);
                let mut item_bottom = crect.bottom();
                let mut item_right = crect.right();

                // Place any attached DynamicBoundaryCap cleanly below its parent card.
                if let Some(b_indices) = boundaries_by_card.get(&graph.cards[gi].id) {
                    for &bi in b_indices {
                        let by = round_half(item_bottom + BOUNDARY_GAP_Y);
                        let brect = LayoutRect::snapped(
                            cursor_x,
                            by,
                            BOUNDARY_W.max(cw.min(256.0)),
                            BOUNDARY_H,
                        );
                        boundary_local_rects.insert(bi, brect);
                        item_bottom = brect.bottom();
                        item_right = item_right.max(brect.right());
                    }
                }

                max_bottom = max_bottom.max(item_bottom);
                max_right = max_right.max(item_right);
                cursor_y = round_half(item_bottom + CARD_GAP_Y);
            }

            cursor_x = round_half(cursor_x + col_w + card_gap_x);
        }

        let pkg_w = round_half((max_right + PKG_PAD_X + PKG_INNER_GUTTER).max(PKG_PROXY_W));
        let pkg_h = round_half((max_bottom + PKG_PAD_BOTTOM).max(PKG_PROXY_H));
        pkg_local_sizes[pidx] = (pkg_w, pkg_h);
    }

    // Step 4B: Pack macro layers using deterministic skyline placement (LR or TB).
    let lr = graph.mode.is_left_to_right();
    let mut pkg_world_rects: Vec<LayoutRect> = vec![LayoutRect::default(); graph.packages.len()];

    if lr {
        let mut layer_x = CANVAS_MARGIN_X;
        for (li, layer) in macro_layers.iter().enumerate() {
            if layer.is_empty() {
                continue;
            }
            let mut cursor_y = round_half(top_headroom);
            let mut max_layer_w = 0.0f32;
            for &pidx in layer {
                let (pw, ph) = pkg_local_sizes[pidx];
                pkg_world_rects[pidx] = LayoutRect::snapped(layer_x, cursor_y, pw, ph);
                max_layer_w = max_layer_w.max(pw);
                cursor_y = round_half(cursor_y + ph + SIBLING_PKG_GAP);
            }
            // Scale inter-layer gutter slightly by cross-layer traffic for clean pill lanes.
            let cross_traffic = count_edges_leaving_layer(graph, card_index, pkg_index, layer);
            let gap = round_half(MACRO_GAP_X.max((cross_traffic as f32) * 14.0 + 56.0).min(180.0).max(card_gap_x));
            let _ = li;
            layer_x = round_half(layer_x + max_layer_w + gap);
        }
    } else {
        // TB orientation for Map (`Explore`) and `Diff`: macro layers stack top-to-bottom.
        let mut layer_y = round_half(top_headroom);
        for layer in macro_layers {
            if layer.is_empty() {
                continue;
            }
            let mut cursor_x = CANVAS_MARGIN_X;
            let mut max_layer_h = 0.0f32;
            for &pidx in layer {
                let (pw, ph) = pkg_local_sizes[pidx];
                pkg_world_rects[pidx] = LayoutRect::snapped(cursor_x, layer_y, pw, ph);
                max_layer_h = max_layer_h.max(ph);
                cursor_x = round_half(cursor_x + pw + SIBLING_PKG_GAP + 24.0);
            }
            let cross_traffic = count_edges_leaving_layer(graph, card_index, pkg_index, layer);
            let gap = round_half(MACRO_GAP_Y.max((cross_traffic as f32) * 12.0 + 64.0).min(168.0));
            layer_y = round_half(layer_y + max_layer_h + gap);
        }
    }

    // Step 4C: Write world rects to packages, cards, boundaries, and compute exact port anchors.
    for (pidx, pkg) in graph.packages.iter_mut().enumerate() {
        pkg.rect = Some(pkg_world_rects[pidx]);
    }

    for (gi, card) in graph.cards.iter_mut().enumerate() {
        let Some(&pidx) = pkg_index.get(&card.package_id) else {
            card.rect = None;
            continue;
        };
        if graph.packages[pidx].collapsed || !card.is_active() {
            card.rect = None;
            for port in &mut card.ports {
                port.anchor = None;
            }
            continue;
        }
        if let Some(&local) = card_local_rects.get(&gi) {
            let pkg_r = pkg_world_rects[pidx];
            let world = LayoutRect::snapped(pkg_r.x + local.x, pkg_r.y + local.y, local.w, local.h);
            card.rect = Some(world);

            let mut in_slot = 0usize;
            let mut out_slot = 0usize;
            for port in &mut card.ports {
                match port.side {
                    PortSide::In => {
                        let py = round_half(
                            world.y + CARD_HEADER_H + (in_slot as f32) * CARD_PORT_PITCH + 11.0,
                        );
                        port.anchor = Some(Point2D::snapped(world.x, py));
                        in_slot += 1;
                    }
                    PortSide::Out => {
                        let py = round_half(
                            world.y + CARD_HEADER_H + (out_slot as f32) * CARD_PORT_PITCH + 11.0,
                        );
                        port.anchor = Some(Point2D::snapped(world.right(), py));
                        out_slot += 1;
                    }
                }
            }
        }
    }

    for (bi, boundary) in graph.boundaries.iter_mut().enumerate() {
        let Some(&ci) = card_index.get(&boundary.parent_card_id) else {
            boundary.rect = None;
            continue;
        };
        let Some(&pidx) = pkg_index.get(&graph.cards[ci].package_id) else {
            boundary.rect = None;
            continue;
        };
        if graph.packages[pidx].collapsed || !graph.cards[ci].is_active() {
            boundary.rect = None;
            continue;
        }
        if let Some(&local) = boundary_local_rects.get(&bi) {
            let pkg_r = pkg_world_rects[pidx];
            boundary.rect = Some(LayoutRect::snapped(
                pkg_r.x + local.x,
                pkg_r.y + local.y,
                local.w,
                local.h,
            ));
        }
    }
}

fn count_edges_leaving_layer(
    graph: &VizGraph,
    card_index: &BTreeMap<String, usize>,
    pkg_index: &BTreeMap<String, usize>,
    layer: &[usize],
) -> usize {
    let set: BTreeSet<usize> = layer.iter().copied().collect();
    graph
        .pills
        .iter()
        .filter(|p| {
            !p.is_back_edge
                && !p.hidden_transitive
                && card_index
                    .get(&p.src_card)
                    .and_then(|&ci| pkg_index.get(&graph.cards[ci].package_id))
                    .is_some_and(|pidx| set.contains(pidx))
        })
        .count()
}

/// Stage 5: Track-separated inter-layer smoothstep routing, orthogonal package-gutter routing,
/// upper dashed back-edge arcs, and `BundledCallPill` placement at the midpoint of each route.
///
/// A pill never leaves its edge. When the midpoint of a route has no free space, the edge takes
/// another route.
fn stage5_route_and_place_pills(
    graph: &mut VizGraph,
    card_index: &BTreeMap<String, usize>,
    pkg_index: &BTreeMap<String, usize>,
    pkg_ranks: &BTreeMap<usize, u16>,
    top_headroom: f32,
) {
    // Collect all card + boundary + collapsed-package obstacle rects (used for collision-free routing & pills).
    let mut card_obstacles: Vec<(String, LayoutRect)> = Vec::new();
    for card in &graph.cards {
        if let Some(r) = card.rect {
            card_obstacles.push((card.id.clone(), r));
        }
    }
    for b in &graph.boundaries {
        if let Some(r) = b.rect {
            card_obstacles.push((b.id.clone(), r));
        }
    }
    for pkg in &graph.packages {
        if pkg.collapsed {
            if let Some(r) = pkg.rect {
                card_obstacles.push((pkg.id.clone(), r));
            }
        }
    }

    // Group active pills by gutter key so we fan tracks deterministically across each gutter.
    let mut gutter_groups: BTreeMap<(u16, u16), Vec<usize>> = BTreeMap::new();
    let mut resolved_endpoints: Vec<Option<(Point2D, Point2D, usize, usize)>> =
        vec![None; graph.pills.len()];

    for (idx, pill) in graph.pills.iter().enumerate() {
        if pill.hidden_transitive {
            continue;
        }
        let (Some(&su), Some(&sv)) = (card_index.get(&pill.src_card), card_index.get(&pill.dst_card))
        else {
            continue;
        };
        let (Some(&pu), Some(&pv)) = (
            pkg_index.get(&graph.cards[su].package_id),
            pkg_index.get(&graph.cards[sv].package_id),
        ) else {
            continue;
        };
        if (!graph.cards[su].is_active() && !graph.packages[pu].collapsed)
            || (!graph.cards[sv].is_active() && !graph.packages[pv].collapsed)
        {
            continue;
        }
        // Skip internal edges inside a collapsed package.
        if pu == pv && graph.packages[pu].collapsed {
            continue;
        }

        let src_pt = resolve_port_anchor(&graph.cards[su], &graph.packages[pu], &pill.src_port, PortSide::Out);
        let dst_pt = resolve_port_anchor(&graph.cards[sv], &graph.packages[pv], &pill.dst_port, PortSide::In);
        let (Some(p0), Some(p1)) = (src_pt, dst_pt) else {
            continue;
        };
        resolved_endpoints[idx] = Some((p0, p1, pu, pv));
        let ru = *pkg_ranks.get(&pu).unwrap_or(&0);
        let rv = *pkg_ranks.get(&pv).unwrap_or(&0);
        gutter_groups.entry((ru, rv)).or_default().push(idx);
    }

    // Sort each gutter group by target Y (tie-break by source Y, pill id) to minimize corridor crossings.
    let mut track_slot: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
    for indices in gutter_groups.values_mut() {
        indices.sort_by(|&a, &b| {
            let ea = resolved_endpoints[a].unwrap();
            let eb = resolved_endpoints[b].unwrap();
            ea.1.y
                .total_cmp(&eb.1.y)
                .then_with(|| ea.0.y.total_cmp(&eb.0.y))
                .then_with(|| graph.pills[a].id.cmp(&graph.pills[b].id))
        });
        let total = indices.len();
        for (slot, &idx) in indices.iter().enumerate() {
            track_slot.insert(idx, (slot, total));
        }
    }

    let max_canvas_y = graph
        .packages
        .iter()
        .filter_map(|p| p.rect.map(LayoutRect::bottom))
        .fold(top_headroom + 200.0, f32::max);
    let bus_rows = free_bus_rows(graph, &card_obstacles);
    let mut space = RouteSpace {
        obstacles: card_obstacles.iter().map(|(_, r)| *r).collect(),
        pills: Vec::new(),
        segments: Vec::new(),
    };

    // Back-edge arcs have fixed lanes above all packages, so they go first.
    let mut order: Vec<usize> = (0..graph.pills.len()).collect();
    order.sort_by_key(|&idx| !graph.pills[idx].is_back_edge);
    let mut back_edge_track = 0usize;

    for idx in order {
        let Some((p0, p1, pu, pv)) = resolved_endpoints[idx] else {
            graph.pills[idx].route = None;
            continue;
        };
        let (slot, total) = track_slot.get(&idx).copied().unwrap_or((0, 1));
        let pill_w = pill_width(&graph.pills[idx]);

        let shape = if graph.pills[idx].is_back_edge {
            // Back-edge: upper dashed arc clearing all packages by >= 18px.
            let y_arc = (top_headroom - 22.0 - (back_edge_track as f32) * PILL_LANE)
                .max(HEADER_BAR_HEIGHT + 14.0);
            back_edge_track += 1;
            RouteShape::orthogonal(p0, p1, TURN_OFFSETS[slot % TURN_OFFSETS.len()], y_arc)
        } else {
            let has_corridor = p1.x > p0.x + 24.0
                && corridor_is_clear(
                    p0,
                    p1,
                    &graph.pills[idx].src_card,
                    &graph.pills[idx].dst_card,
                    &graph.packages[pu].id,
                    &graph.packages[pv].id,
                    &card_obstacles,
                );
            let smooth = if has_corridor {
                // Forward inter-layer smoothstep cubics: the own track first, then the others.
                let span_x = p1.x - p0.x;
                let margin = (span_x * 0.18).min(24.0);
                let own_track = (slot as f32 + 1.0) / (total as f32 + 1.0);
                let options = [own_track, 0.5, 0.35, 0.65, 0.2, 0.8]
                    .map(|f| RouteShape::smooth(p0, p1, p0.x + margin + f * (span_x - margin * 2.0)));
                space.cheapest(options, pill_w, 0.0)
            } else {
                None
            };
            smooth
                .or_else(|| {
                    // Orthogonal route through a free row between cards or packages.
                    let options = bus_rows.iter().flat_map(|&y| {
                        (0..TURN_OFFSETS.len()).map(move |i| {
                            let offset = TURN_OFFSETS[(slot + i) % TURN_OFFSETS.len()];
                            RouteShape::orthogonal(p0, p1, offset, y)
                        })
                    });
                    space.cheapest(options, pill_w, 1.0)
                })
                .unwrap_or_else(|| {
                    // No free row: a lane of its own below all packages. Each placed pill blocks
                    // two lanes at most, so one of these lanes is free.
                    let offset = TURN_OFFSETS[slot % TURN_OFFSETS.len()];
                    let lane = |k: usize| {
                        let y = max_canvas_y + PILL_LANE * (k as f32 + 1.0);
                        RouteShape::orthogonal(p0, p1, offset, y)
                    };
                    let last = space.pills.len() * 2;
                    (0..last)
                        .map(lane)
                        .find(|shape| space.pill_fits(shape.pill_rect(pill_w)))
                        .unwrap_or_else(|| lane(last))
                })
        };

        let pill_rect = shape.pill_rect(pill_w);
        space.pills.push(pill_rect);
        space
            .segments
            .extend(shape.waypoints.windows(2).map(|w| segment_rect(w[0], w[1])));
        graph.pills[idx].route = Some(EdgeRoute {
            path_d: shape.path_d(),
            waypoints: shape.waypoints,
            pill_rect,
            arrow_tip: p1,
            arrow_from: shape.arrow_from,
        });
    }
}

/// Pill width for its label text.
fn pill_width(pill: &BundledCallPill) -> f32 {
    round_half((pill.pill_label().chars().count() as f32 * 6.5 + 22.0).max(54.0))
}

/// Geometry of one candidate route from `p0` to `p1`.
struct RouteShape {
    /// Corners of an orthogonal route, or points on a smooth curve.
    waypoints: Vec<Point2D>,
    /// X of both control points of a smooth cubic. `None` for an orthogonal route.
    control_x: Option<f32>,
    /// Curve midpoint `B(0.5)`, or the midpoint of the middle segment of an orthogonal route.
    /// Always on the drawn path.
    mid: Point2D,
    arrow_from: Point2D,
}

impl RouteShape {
    /// Cubic with horizontal ends and both control points at `control_x`.
    fn smooth(p0: Point2D, p1: Point2D, control_x: f32) -> Self {
        let cx = round_half(control_x);
        let at = |t: f32| {
            let s = 1.0 - t;
            let (b0, b1, b2, b3) = (s * s * s, 3.0 * s * s * t, 3.0 * s * t * t, t * t * t);
            Point2D::snapped(
                b0 * p0.x + (b1 + b2) * cx + b3 * p1.x,
                (b0 + b1) * p0.y + (b2 + b3) * p1.y,
            )
        };
        Self {
            waypoints: (0..=8u8).map(|i| at(f32::from(i) / 8.0)).collect(),
            control_x: Some(cx),
            mid: at(0.5),
            arrow_from: Point2D::snapped(cx, p1.y),
        }
    }

    /// Five segments: out of `p0`, along the horizontal bus at `y_bus`, into `p1`.
    fn orthogonal(p0: Point2D, p1: Point2D, offset: f32, y_bus: f32) -> Self {
        let bus_start = Point2D::snapped(p0.x + offset, y_bus);
        let bus_end = Point2D::snapped(p1.x - offset, y_bus);
        let turn_in = Point2D::snapped(bus_end.x, p1.y);
        Self {
            waypoints: vec![
                p0,
                Point2D::snapped(bus_start.x, p0.y),
                bus_start,
                bus_end,
                turn_in,
                p1,
            ],
            control_x: None,
            mid: Point2D::snapped((bus_start.x + bus_end.x) * 0.5, y_bus),
            arrow_from: turn_in,
        }
    }

    fn pill_rect(&self, pill_w: f32) -> LayoutRect {
        LayoutRect::snapped(
            self.mid.x - pill_w * 0.5,
            self.mid.y - PILL_H * 0.5,
            pill_w,
            PILL_H,
        )
    }

    fn path_d(&self) -> String {
        let (Some(cx), Some(p0), Some(p1)) =
            (self.control_x, self.waypoints.first(), self.waypoints.last())
        else {
            return rounded_orthogonal_path(&self.waypoints, 8.0);
        };
        format!(
            "M {},{} C {},{} {},{} {},{}",
            fmt_px(p0.x),
            fmt_px(p0.y),
            fmt_px(cx),
            fmt_px(p0.y),
            fmt_px(cx),
            fmt_px(p1.y),
            fmt_px(p1.x),
            fmt_px(p1.y)
        )
    }

    /// Vertical distance that the route covers.
    fn detour(&self) -> f32 {
        self.waypoints
            .windows(2)
            .map(|w| (w[1].y - w[0].y).abs())
            .sum()
    }
}

/// Bounding box of a segment. Its area is zero when the segment is horizontal or vertical.
fn segment_rect(a: Point2D, b: Point2D) -> LayoutRect {
    LayoutRect::snapped(a.x.min(b.x), a.y.min(b.y), (a.x - b.x).abs(), (a.y - b.y).abs())
}

/// What the routes placed so far leave free.
struct RouteSpace {
    /// Cards, boundary caps and collapsed packages.
    obstacles: Vec<LayoutRect>,
    pills: Vec<LayoutRect>,
    /// Segments of all placed routes.
    segments: Vec<LayoutRect>,
}

impl RouteSpace {
    fn pill_fits(&self, pill: LayoutRect) -> bool {
        let padded = pill.inflated(PILL_PAD_CLEARANCE);
        pill.x >= 8.0
            && pill.y >= HEADER_BAR_HEIGHT + 4.0
            && !self
                .obstacles
                .iter()
                .chain(&self.pills)
                .any(|r| padded.intersects(*r))
    }

    /// The route with the lowest cost whose pill fits at the midpoint and that crosses no card.
    /// The first one wins a tie. `detour_weight` is the cost of one vertical pixel.
    fn cheapest(
        &self,
        options: impl IntoIterator<Item = RouteShape>,
        pill_w: f32,
        detour_weight: f32,
    ) -> Option<RouteShape> {
        let mut best: Option<(f32, RouteShape)> = None;
        for shape in options {
            let detour = shape.detour() * detour_weight;
            if best.as_ref().is_some_and(|(cost, _)| detour >= *cost) {
                continue;
            }
            let pill = shape.pill_rect(pill_w);
            let crosses_card = shape.waypoints.windows(2).any(|w| {
                let segment = segment_rect(w[0], w[1]);
                self.obstacles.iter().any(|r| segment.intersects(*r))
            });
            if crosses_card || !self.pill_fits(pill) {
                continue;
            }
            // A pill on the line of another edge, or two lines on top of each other, are hard to
            // read but correct.
            let covered = self.segments.iter().filter(|s| pill.intersects(**s)).count();
            let shared = shape
                .waypoints
                .windows(2)
                .skip(1)
                .map(|w| segment_rect(w[0], w[1]).inflated(3.0))
                .map(|s| self.segments.iter().filter(|o| runs_along(s, **o)).count())
                .sum::<usize>();
            let cost = detour + covered as f32 * 60.0 + shared as f32 * 40.0;
            if best.as_ref().is_none_or(|(lowest, _)| cost < *lowest) {
                best = Some((cost, shape));
            }
        }
        best.map(|(_, shape)| shape)
    }
}

/// True when `other` lies inside the widened segment `lane` for more than a crossing.
fn runs_along(lane: LayoutRect, other: LayoutRect) -> bool {
    let overlap_x = lane.right().min(other.right()) - lane.x.max(other.x);
    let overlap_y = lane.bottom().min(other.bottom()) - lane.y.max(other.y);
    overlap_x >= 0.0 && overlap_y >= 0.0 && overlap_x.max(overlap_y) > 8.0
}

/// Rows just above and below each card, boundary cap and package, where a bus can run.
fn free_bus_rows(graph: &VizGraph, card_obstacles: &[(String, LayoutRect)]) -> Vec<f32> {
    let half_lane = PILL_LANE * 0.5;
    let mut rows: Vec<f32> = card_obstacles
        .iter()
        .map(|(_, r)| *r)
        .chain(graph.packages.iter().filter_map(|p| p.rect))
        .flat_map(|r| {
            [
                r.y - half_lane,
                r.bottom() + half_lane,
                r.y - half_lane - PILL_LANE,
                r.bottom() + half_lane + PILL_LANE,
            ]
        })
        .map(round_half)
        .collect();
    rows.sort_by(f32::total_cmp);
    rows.dedup();
    rows
}

fn resolve_port_anchor(
    card: &crate::ir::ComponentCard,
    pkg: &crate::ir::CompoundPackage,
    port_id: &str,
    fallback_side: PortSide,
) -> Option<Point2D> {
    if pkg.collapsed {
        let r = pkg.rect?;
        return Some(match fallback_side {
            PortSide::In => Point2D::snapped(r.x, r.center_y()),
            PortSide::Out => Point2D::snapped(r.right(), r.center_y()),
        });
    }
    if let Some(port) = card.ports.iter().find(|p| p.id == port_id) {
        if let Some(a) = port.anchor {
            return Some(a);
        }
    }
    let r = card.rect?;
    Some(match fallback_side {
        PortSide::In => Point2D::snapped(r.x, r.center_y()),
        PortSide::Out => Point2D::snapped(r.right(), r.center_y()),
    })
}

fn corridor_is_clear(
    p0: Point2D,
    p1: Point2D,
    src_card: &str,
    dst_card: &str,
    src_pkg: &str,
    dst_pkg: &str,
    obstacles: &[(String, LayoutRect)],
) -> bool {
    let min_x = p0.x.min(p1.x) + 4.0;
    let max_x = p0.x.max(p1.x) - 4.0;
    let min_y = p0.y.min(p1.y);
    let max_y = p0.y.max(p1.y);
    if max_x <= min_x {
        return false;
    }
    let probe = LayoutRect::snapped(min_x, min_y, max_x - min_x, (max_y - min_y).max(2.0));
    for (id, rect) in obstacles {
        if id == src_card || id == dst_card || id == src_pkg || id == dst_pkg {
            continue;
        }
        if probe.intersects(*rect) {
            return false;
        }
    }
    true
}

fn rounded_orthogonal_path(points: &[Point2D], radius: f32) -> String {
    if points.is_empty() {
        return String::new();
    }
    if points.len() == 1 {
        return format!("M {},{}", fmt_px(points[0].x), fmt_px(points[0].y));
    }
    let mut out = format!("M {},{}", fmt_px(points[0].x), fmt_px(points[0].y));
    for i in 1..points.len() - 1 {
        let prev = points[i - 1];
        let curr = points[i];
        let next = points[i + 1];
        let dx1 = curr.x - prev.x;
        let dy1 = curr.y - prev.y;
        let dx2 = next.x - curr.x;
        let dy2 = next.y - curr.y;
        let len1 = (dx1 * dx1 + dy1 * dy1).sqrt();
        let len2 = (dx2 * dx2 + dy2 * dy2).sqrt();
        let r = radius.min(len1 * 0.45).min(len2 * 0.45);
        if r < 1.0 {
            out.push_str(&format!(" L {},{}", fmt_px(curr.x), fmt_px(curr.y)));
            continue;
        }
        let bx = round_half(curr.x - (dx1 / len1) * r);
        let by = round_half(curr.y - (dy1 / len1) * r);
        let ax = round_half(curr.x + (dx2 / len2) * r);
        let ay = round_half(curr.y + (dy2 / len2) * r);
        out.push_str(&format!(
            " L {},{} Q {},{} {},{}",
            fmt_px(bx),
            fmt_px(by),
            fmt_px(curr.x),
            fmt_px(curr.y),
            fmt_px(ax),
            fmt_px(ay)
        ));
    }
    let last = points[points.len() - 1];
    out.push_str(&format!(" L {},{}", fmt_px(last.x), fmt_px(last.y)));
    out
}

fn finalize_canvas_bounds(graph: &mut VizGraph) {
    let mut max_x = 480.0f32;
    let mut max_y = 260.0f32;

    for pkg in &graph.packages {
        if let Some(r) = pkg.rect {
            max_x = max_x.max(r.right());
            max_y = max_y.max(r.bottom());
        }
    }
    for card in &graph.cards {
        if let Some(r) = card.rect {
            max_x = max_x.max(r.right());
            max_y = max_y.max(r.bottom());
        }
    }
    for b in &graph.boundaries {
        if let Some(r) = b.rect {
            max_x = max_x.max(r.right());
            max_y = max_y.max(r.bottom());
        }
    }
    for pill in &graph.pills {
        if let Some(route) = &pill.route {
            max_x = max_x.max(route.pill_rect.right());
            max_y = max_y.max(route.pill_rect.bottom());
            for wp in &route.waypoints {
                max_x = max_x.max(wp.x);
                max_y = max_y.max(wp.y);
            }
        }
    }

    graph.stats.canvas_width = round_half(max_x + CANVAS_MARGIN_X);
    graph.stats.canvas_height = round_half(max_y + CANVAS_MARGIN_BOTTOM);
}
