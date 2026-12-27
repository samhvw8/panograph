//! Deterministic 20-iteration anchor-only Personalized PageRank (`PPR`) and
//! `MaxIDF`-weighted Reciprocal Rank Fusion (`RRF`) (`W1.3`).
//!
//! Strictly traverses CSR structural edges only (zero co-occurrence or git-history edges),
//! evaluates in strictly ascending `NodeId` order with `dangling_mass * P` redistribution
//! for zero float64 drift, and supports `PANO_PPR_ALPHA` env sweep (default `0.70`).

use std::collections::{BTreeMap, BTreeSet};

use pano_core::{EdgeFlags, EdgeKind, NodeId, NodeKind};
use pano_storage::AdjacentEdge;

use crate::engine::QueryEngine;

/// Default damping / continuation probability `alpha` (`PANO_PPR_ALPHA`).
pub const DEFAULT_PPR_ALPHA: f64 = 0.70;

/// Fixed power-iteration count for deterministic anchor-only PPR.
pub const DEFAULT_PPR_ITERATIONS: usize = 20;

/// Default `RRF` smoothing constant `k`.
pub const DEFAULT_RRF_K: f64 = 60.0;

/// Configuration for deterministic anchor-only PPR.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PprConfig {
    /// Continuation probability `alpha` in `(0.0, 1.0)` (default `0.70`, or `PANO_PPR_ALPHA`).
    pub alpha: f64,
    /// Power iterations (default `20`).
    pub iterations: usize,
    /// Neighborhood expansion radius around anchors (default `1`-hop fast path `< 5 ms`).
    pub max_hops: u8,
    /// Maximum active subgraph nodes to keep latency bounded `< 5 ms`.
    pub max_nodes: usize,
    /// Per-node neighbor fanout cap during subgraph discovery.
    pub max_fanout_per_node: usize,
}

impl Default for PprConfig {
    fn default() -> Self {
        Self {
            alpha: read_ppr_alpha(),
            iterations: DEFAULT_PPR_ITERATIONS,
            max_hops: 1,
            max_nodes: 512,
            max_fanout_per_node: 64,
        }
    }
}

/// Read `PANO_PPR_ALPHA` from environment, returning [`DEFAULT_PPR_ALPHA`] (`0.70`)
/// when unset, non-numeric, or outside `(0.0, 1.0)`.
#[must_use]
pub fn read_ppr_alpha() -> f64 {
    std::env::var("PANO_PPR_ALPHA")
        .ok()
        .and_then(|raw| raw.trim().parse::<f64>().ok())
        .filter(|&a| a.is_finite() && a > 0.0 && a < 1.0)
        .unwrap_or(DEFAULT_PPR_ALPHA)
}

/// Single node's stationary PPR score.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PprScore {
    pub nid: NodeId,
    pub score: f64,
}

/// Structural CSR edge base weight for PPR (zero co-occurrence / git-history edges).
///
/// - `Imports` / `Exports`: `1.0` (`0.7` when either endpoint is a barrel/re-export file)
/// - `References` / `TypeOf` / `Extends` / `Implements` / `Overrides`: `0.8`
/// - `Calls` / `Instantiates` / `Returns`: `0.5 * (confidence / 100.0)`
/// - `Decorates` / `Contains` / cross-tier config/env/SQL: `0.3`
#[must_use]
pub fn structural_edge_weight(edge: &AdjacentEdge, barrel_endpoint: bool) -> f64 {
    if edge.flags.contains(EdgeFlags::CROSS_TIER) {
        return 0.3;
    }
    match edge.kind {
        EdgeKind::Imports | EdgeKind::Exports => {
            if barrel_endpoint {
                0.7
            } else {
                1.0
            }
        }
        EdgeKind::References
        | EdgeKind::TypeOf
        | EdgeKind::Extends
        | EdgeKind::Implements
        | EdgeKind::Overrides => 0.8,
        EdgeKind::Calls | EdgeKind::Instantiates | EdgeKind::Returns => {
            let conf = edge.confidence.clamp(1, 100) as f64 / 100.0;
            0.5 * conf
        }
        EdgeKind::Decorates | EdgeKind::Contains => 0.3,
    }
}

/// True when `rel_path` is a barrel/re-export index file (`index.*`, `__init__.py`, `mod.rs`).
#[must_use]
pub fn is_barrel_filename(rel_path: &str) -> bool {
    let base = rel_path
        .rsplit('/')
        .next()
        .unwrap_or(rel_path)
        .to_ascii_lowercase();
    base == "__init__.py"
        || base == "mod.rs"
        || base.starts_with("index.")
}

/// True when a symbol name is a generic boilerplate verb (`init`, `new`, `default`, `config`,
/// `run`, `main`) that should receive `0.5x` PPR target damping.
#[must_use]
pub fn is_boilerplate_verb(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "init" | "new" | "default" | "config" | "run" | "main"
    )
}

/// True when a symbol is a trivial Java/Kotlin accessor (`get*`/`set*`/`is*` with small span `<= 5` lines).
#[must_use]
pub fn is_java_kotlin_trivial_accessor(
    rel_path: &str,
    name: &str,
    start_line: u32,
    end_line: u32,
) -> bool {
    let lower_path = rel_path.to_ascii_lowercase();
    if !(lower_path.ends_with(".java")
        || lower_path.ends_with(".kt")
        || lower_path.ends_with(".kts"))
    {
        return false;
    }
    let span = end_line.saturating_sub(start_line).saturating_add(1);
    if span > 5 {
        return false;
    }
    let matches_prefix = |prefix: &str| -> bool {
        name.strip_prefix(prefix)
            .and_then(|rest| rest.chars().next())
            .is_some_and(|c| c.is_ascii_uppercase())
    };
    matches_prefix("get") || matches_prefix("set") || matches_prefix("is")
}

/// Determine whether a file in `engine` acts as a barrel file (barrel filename AND majority
/// of its symbols/edges are imports/exports/re-exports).
fn is_barrel_file(engine: &QueryEngine, rel_path: &str, fid: pano_core::FileId) -> bool {
    if !is_barrel_filename(rel_path) {
        return false;
    }
    let nodes = engine.nodes_in_file_fast(fid, 64);
    if nodes.is_empty() {
        return true;
    }
    let mut non_file_total = 0usize;
    let mut reexport_like = 0usize;
    for nid in nodes {
        if let Some(rec) = engine.get_node(nid) {
            if rec.kind == NodeKind::File {
                continue;
            }
            non_file_total += 1;
            if matches!(rec.kind, NodeKind::Import | NodeKind::Export) {
                reexport_like += 1;
            }
        }
    }
    if non_file_total == 0 {
        return true;
    }
    reexport_like * 2 >= non_file_total
}

/// Compute target damping multiplier for `target_nid`:
/// - `1.0 / sqrt(in_deg.max(1))`
/// - `0.35x` for barrel files (`index.*`, `__init__.py`, `mod.rs` with mostly re-exports)
/// - `0.50x` for boilerplate verbs (`init`, `new`, `default`, `config`, `run`, `main`)
/// - `0.40x` for Java/Kotlin trivial accessors (`get*`/`set*`/`is*` with small span)
fn target_damping(engine: &QueryEngine, target_nid: NodeId, in_deg: usize, is_barrel: bool) -> f64 {
    let mut damp = 1.0 / (in_deg.max(1) as f64).sqrt();
    if is_barrel {
        damp *= 0.35;
    }
    if let Some(rec) = engine.get_node(target_nid) {
        if is_boilerplate_verb(&rec.name) {
            damp *= 0.5;
        }
        if let Some(fe) = engine.file_entry(rec.file_id)
            && is_java_kotlin_trivial_accessor(&fe.path, &rec.name, rec.start_line, rec.end_line)
        {
            damp *= 0.4;
        }
    }
    damp
}

/// Run deterministic `20`-iteration anchor-only Personalized PageRank on the local CSR
/// structural subgraph around `anchors`.
///
/// Guarantees **0 float64 drift** regardless of anchor input order:
/// - Anchor seeds are merged and normalized in strictly ascending `NodeId` order.
/// - Subgraph nodes are sorted strictly ascending by `NodeId`.
/// - Transition lists and `dangling_mass * P` redistribution execute in ascending `NodeId` order.
#[must_use]
pub fn compute_anchor_ppr(
    engine: &QueryEngine,
    anchors: &[(NodeId, f64)],
    config: &PprConfig,
) -> Vec<PprScore> {
    if anchors.is_empty() || config.iterations == 0 || config.max_nodes == 0 {
        return Vec::new();
    }

    // 1. Canonicalize anchor personalization map in ascending `NodeId` order.
    let mut seed_weights: BTreeMap<NodeId, f64> = BTreeMap::new();
    for &(nid, w) in anchors {
        if w.is_finite() && w > 0.0 && engine.get_node(nid).is_some() {
            *seed_weights.entry(nid).or_insert(0.0) += w;
        }
    }
    if seed_weights.is_empty() {
        return Vec::new();
    }

    // 2. Discover local structural neighborhood (default 1-hop fast path < 5 ms).
    let mut active_set: BTreeSet<NodeId> = seed_weights.keys().copied().collect();
    let mut frontier: Vec<NodeId> = active_set.iter().copied().collect();
    let max_hops = config.max_hops.max(1);
    let max_nodes = config.max_nodes.max(active_set.len());

    for _hop in 0..max_hops {
        if frontier.is_empty() || active_set.len() >= max_nodes {
            break;
        }
        let mut next_frontier: BTreeSet<NodeId> = BTreeSet::new();
        for &u in &frontier {
            let mut peers: Vec<NodeId> = Vec::new();
            for e in engine.forward_neighbors(u) {
                peers.push(e.peer);
            }
            for e in engine.reverse_neighbors(u) {
                peers.push(e.peer);
            }
            peers.sort_unstable();
            peers.dedup();
            for v in peers.into_iter().take(config.max_fanout_per_node) {
                if active_set.len() >= max_nodes {
                    break;
                }
                if engine.get_node(v).is_some() && active_set.insert(v) {
                    next_frontier.insert(v);
                }
            }
            if active_set.len() >= max_nodes {
                break;
            }
        }
        frontier = next_frontier.into_iter().collect();
    }

    // Active nodes strictly sorted ascending by `NodeId`.
    let nodes: Vec<NodeId> = active_set.into_iter().collect();
    let m = nodes.len();
    let index_of = |nid: NodeId| -> Option<usize> { nodes.binary_search(&nid).ok() };

    // 3. Build normalized personalization vector `P` in ascending `NodeId` order.
    let mut p_vec = vec![0.0f64; m];
    let mut p_sum = 0.0f64;
    for (nid, w) in &seed_weights {
        if let Some(idx) = index_of(*nid) {
            p_vec[idx] = *w;
            p_sum += *w;
        }
    }
    if p_sum <= 0.0 {
        return Vec::new();
    }
    for val in &mut p_vec {
        *val /= p_sum;
    }

    // Cache barrel-file classification and target damping per active node.
    let mut barrel_cache: BTreeMap<pano_core::FileId, bool> = BTreeMap::new();
    let mut is_node_barrel = vec![false; m];
    let mut in_deg_arr = vec![0usize; m];
    for (i, &nid) in nodes.iter().enumerate() {
        in_deg_arr[i] = engine.reverse_neighbors(nid).len();
        if let Some(rec) = engine.get_node(nid) {
            let b = *barrel_cache.entry(rec.file_id).or_insert_with(|| {
                engine
                    .file_entry(rec.file_id)
                    .is_some_and(|fe| is_barrel_file(engine, &fe.path, rec.file_id))
            });
            is_node_barrel[i] = b;
        }
    }
    let mut damp_arr = vec![1.0f64; m];
    for i in 0..m {
        damp_arr[i] = target_damping(engine, nodes[i], in_deg_arr[i], is_node_barrel[i]);
    }

    // 4. Build weighted transition adjacency lists in strictly ascending `(u, v)` order.
    // Traverse both forward structural edges and damped reverse structural edges so
    // anchor seeds propagate cleanly to both callees and direct callers/subtypes.
    let mut adj: Vec<Vec<(usize, f64)>> = vec![Vec::new(); m];
    let mut out_sums = vec![0.0f64; m];

    for (u_idx, &u_nid) in nodes.iter().enumerate() {
        let mut weights_by_v: BTreeMap<usize, f64> = BTreeMap::new();

        // Forward CSR edges.
        let mut fwd = engine.forward_neighbors(u_nid);
        fwd.sort_by_key(|e| (e.peer, e.kind as u8, e.callsite_line));
        for e in fwd {
            let Some(v_idx) = index_of(e.peer) else {
                continue;
            };
            if v_idx == u_idx {
                continue;
            }
            let barrel_ep = is_node_barrel[u_idx] || is_node_barrel[v_idx];
            let w = structural_edge_weight(&e, barrel_ep) * damp_arr[v_idx];
            if w > 0.0 {
                *weights_by_v.entry(v_idx).or_insert(0.0) += w;
            }
        }

        // Reverse CSR edges (slightly damped 0.65x so directional flow favors forward
        // dependencies while still discovering callers/implementors of matched interfaces).
        let mut rev = engine.reverse_neighbors(u_nid);
        rev.sort_by_key(|e| (e.peer, e.kind as u8, e.callsite_line));
        for e in rev {
            let Some(v_idx) = index_of(e.peer) else {
                continue;
            };
            if v_idx == u_idx {
                continue;
            }
            let barrel_ep = is_node_barrel[u_idx] || is_node_barrel[v_idx];
            let w = 0.65 * structural_edge_weight(&e, barrel_ep) * damp_arr[v_idx];
            if w > 0.0 {
                *weights_by_v.entry(v_idx).or_insert(0.0) += w;
            }
        }

        let mut row_sum = 0.0f64;
        let mut row = Vec::with_capacity(weights_by_v.len());
        for (v_idx, w) in weights_by_v {
            row_sum += w;
            row.push((v_idx, w));
        }
        adj[u_idx] = row;
        out_sums[u_idx] = row_sum;
    }

    // 5. Run `iterations` power iterations in strictly ascending `NodeId` order with
    //    `dangling_mass * P` redistribution.
    let alpha = if config.alpha.is_finite() && config.alpha > 0.0 && config.alpha < 1.0 {
        config.alpha
    } else {
        DEFAULT_PPR_ALPHA
    };
    let teleport = 1.0 - alpha;

    let mut rank = p_vec.clone();
    let mut next = vec![0.0f64; m];

    for _iter in 0..config.iterations {
        let mut dangling_mass = 0.0f64;
        for u in 0..m {
            if out_sums[u] <= 0.0 {
                dangling_mass += rank[u];
            }
        }

        let base_scale = teleport + alpha * dangling_mass;
        for i in 0..m {
            next[i] = base_scale * p_vec[i];
        }

        for u in 0..m {
            let denom = out_sums[u];
            if denom <= 0.0 || rank[u] <= 0.0 {
                continue;
            }
            let share = alpha * rank[u] / denom;
            for &(v, w) in &adj[u] {
                next[v] += share * w;
            }
        }

        std::mem::swap(&mut rank, &mut next);
    }

    let mut out: Vec<PprScore> = nodes
        .into_iter()
        .zip(rank)
        .filter(|&(_, s)| s > 0.0)
        .map(|(nid, score)| PprScore { nid, score })
        .collect();
    out.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.nid.cmp(&b.nid)));
    out
}

/// Compute `MaxIDF`-adaptive lexical vs structural RRF weights `(w_lex, w_ppr)` where `w_lex + w_ppr = 1.0`.
///
/// High `max_idf` (rare code identifier) assigns stronger lexical weight (`up to 0.90`);
/// lower `max_idf` (natural-language prose) gives balanced structural PPR weight (`up to 0.45`).
#[must_use]
pub fn max_idf_rrf_weights(max_idf: f64) -> (f64, f64) {
    let ratio = (max_idf / 6.0).clamp(0.0, 1.0);
    let w_lex = 0.55 + 0.35 * ratio;
    let w_ppr = 1.0 - w_lex;
    (w_lex, w_ppr)
}

/// Fuse lexical ranking (1-based rank order) and PPR ranking using `MaxIDF`-weighted `RRF`
/// with 0 float64 drift.
#[must_use]
pub fn max_idf_rrf_fuse(
    lexical_order: &[NodeId],
    ppr_scores: &[PprScore],
    max_idf: f64,
    rrf_k: f64,
) -> Vec<(NodeId, f64)> {
    let (w_lex, w_ppr) = max_idf_rrf_weights(max_idf);
    let k = if rrf_k.is_finite() && rrf_k > 0.0 {
        rrf_k
    } else {
        DEFAULT_RRF_K
    };

    let mut lex_rank: BTreeMap<NodeId, usize> = BTreeMap::new();
    for (idx, &nid) in lexical_order.iter().enumerate() {
        lex_rank.entry(nid).or_insert(idx + 1);
    }
    let mut ppr_rank: BTreeMap<NodeId, usize> = BTreeMap::new();
    for (idx, s) in ppr_scores.iter().enumerate() {
        ppr_rank.entry(s.nid).or_insert(idx + 1);
    }

    let mut all_nids: BTreeSet<NodeId> = BTreeSet::new();
    all_nids.extend(lex_rank.keys().copied());
    all_nids.extend(ppr_rank.keys().copied());

    let mut fused: Vec<(NodeId, f64)> = Vec::with_capacity(all_nids.len());
    for nid in all_nids {
        let mut s = 0.0f64;
        if let Some(&r) = lex_rank.get(&nid) {
            s += w_lex / (k + (r as f64));
        }
        if let Some(&r) = ppr_rank.get(&nid) {
            s += w_ppr / (k + (r as f64));
        }
        fused.push((nid, s));
    }
    fused.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    fused
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edge_weights_and_damping_match_spec() {
        let imp = AdjacentEdge {
            peer: NodeId(2),
            kind: EdgeKind::Imports,
            flags: EdgeFlags::NONE,
            callsite_line: 1,
            confidence: 100,
        };
        assert!((structural_edge_weight(&imp, false) - 1.0).abs() < 1e-12);
        assert!((structural_edge_weight(&imp, true) - 0.7).abs() < 1e-12);

        let refs = AdjacentEdge {
            peer: NodeId(3),
            kind: EdgeKind::References,
            flags: EdgeFlags::NONE,
            callsite_line: 2,
            confidence: 100,
        };
        assert!((structural_edge_weight(&refs, false) - 0.8).abs() < 1e-12);

        let call_low = AdjacentEdge {
            peer: NodeId(4),
            kind: EdgeKind::Calls,
            flags: EdgeFlags::NONE,
            callsite_line: 3,
            confidence: 40,
        };
        assert!((structural_edge_weight(&call_low, false) - 0.2).abs() < 1e-12);

        let dec = AdjacentEdge {
            peer: NodeId(5),
            kind: EdgeKind::Decorates,
            flags: EdgeFlags::NONE,
            callsite_line: 4,
            confidence: 100,
        };
        assert!((structural_edge_weight(&dec, false) - 0.3).abs() < 1e-12);

        assert!(is_barrel_filename("src/auth/index.ts"));
        assert!(is_barrel_filename("pkg/__init__.py"));
        assert!(is_barrel_filename("src/mod.rs"));
        assert!(!is_barrel_filename("src/router.rs"));

        assert!(is_boilerplate_verb("init"));
        assert!(is_boilerplate_verb("Main"));
        assert!(!is_boilerplate_verb("verify_token"));

        assert!(is_java_kotlin_trivial_accessor("src/User.java", "getName", 10, 12));
        assert!(is_java_kotlin_trivial_accessor("src/User.kt", "isActive", 20, 22));
        assert!(!is_java_kotlin_trivial_accessor("src/User.java", "getName", 10, 30));
        assert!(!is_java_kotlin_trivial_accessor("src/user.rs", "getName", 10, 12));
    }

    #[test]
    fn max_idf_rrf_adapts_weights_and_fuses_deterministically() {
        let (w_lex_hi, w_ppr_hi) = max_idf_rrf_weights(6.0);
        let (w_lex_lo, w_ppr_lo) = max_idf_rrf_weights(1.0);
        assert!(w_lex_hi > w_lex_lo);
        assert!(w_ppr_lo > w_ppr_hi);
        assert!((w_lex_hi + w_ppr_hi - 1.0).abs() < 1e-12);

        let lex = [NodeId(10), NodeId(20), NodeId(30)];
        let ppr = [
            PprScore { nid: NodeId(20), score: 0.5 },
            PprScore { nid: NodeId(30), score: 0.3 },
            PprScore { nid: NodeId(10), score: 0.2 },
        ];
        let f1 = max_idf_rrf_fuse(&lex, &ppr, 5.5, DEFAULT_RRF_K);
        let f2 = max_idf_rrf_fuse(&lex, &ppr, 5.5, DEFAULT_RRF_K);
        assert_eq!(
            f1.iter().map(|(n, s)| (*n, s.to_bits())).collect::<Vec<_>>(),
            f2.iter().map(|(n, s)| (*n, s.to_bits())).collect::<Vec<_>>()
        );
        // High max_idf keeps lexical #1 ahead.
        assert_eq!(f1[0].0, NodeId(10));
    }
}
